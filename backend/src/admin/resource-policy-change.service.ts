import { randomUUID } from 'node:crypto';

import {
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { AccessSessionService } from '../access/access-session.service';
import { LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import {
  ResourcePolicyChange,
  ResourcePolicyChangeStatus,
} from './resource-policy-change.entity';

interface ChangeContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

@Injectable()
export class ResourcePolicyChangeService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
    private readonly accessSessionService: AccessSessionService,
  ) {}

  list(status?: ResourcePolicyChangeStatus): Promise<ResourcePolicyChange[]> {
    return this.dataSource.getRepository(ResourcePolicyChange).find({
      where: status ? { status } : {},
      order: { requestedAt: 'DESC' },
      take: 200,
    });
  }

  async request(
    resourceCode: string,
    approvalRequired: boolean,
    justification: string,
    context: ChangeContext,
  ): Promise<ResourcePolicyChange> {
    const change = await this.dataSource.transaction(async (manager) => {
      const resource = await manager.getRepository(Resource).findOneBy({
        code: resourceCode,
      });
      if (!resource) throw new NotFoundException('Ресурс не найден');
      if (resource.criticalResource && !approvalRequired) {
        throw new ForbiddenException(
          'Для критического ресурса обязательное согласование нельзя отключить',
        );
      }
      if (resource.approvalRequired === approvalRequired) {
        throw new ConflictException('Запрошенная политика уже действует');
      }

      const repository = manager.getRepository(ResourcePolicyChange);
      if (await repository.existsBy({ resourceCode, status: 'PENDING' })) {
        throw new ConflictException(
          'Для ресурса уже есть незавершённая заявка изменения политики',
        );
      }

      const change = await repository.save(
        repository.create({
          resourceCode,
          requestedApprovalRequired: approvalRequired,
          justification: justification.trim(),
          status: 'PENDING',
          requestedBy: context.actor.username,
          decidedBy: null,
          decidedAt: null,
          decisionComment: null,
        }),
      );
      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'RESOURCE_APPROVAL_POLICY_REQUESTED',
          resultCode: 'SUCCESS',
          severityCode: 'WARN',
          actionCode: 'update_resource',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: resourceCode,
          ipAddress: context.ipAddress,
          message: approvalRequired
            ? 'Запрошено включение обязательного согласования'
            : 'Запрошено отключение обязательного согласования',
        },
        manager,
      );
      return change;
    });
    return change;
  }

  async decide(
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    comment: string | undefined,
    context: ChangeContext,
  ): Promise<ResourcePolicyChange> {
    const change = await this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(ResourcePolicyChange);
      const change = await repository.findOneBy({ id });
      if (!change) {
        throw new NotFoundException('Заявка изменения политики не найдена');
      }
      if (change.status !== 'PENDING') {
        throw new ConflictException('Заявка изменения политики уже обработана');
      }
      if (change.requestedBy === context.actor.username) {
        throw new ConflictException(
          'Нельзя согласовать собственное изменение политики',
        );
      }

      if (decision === 'APPROVED') {
        const resourceRepository = manager.getRepository(Resource);
        const resource = await resourceRepository.findOneBy({
          code: change.resourceCode,
        });
        if (!resource) {
          throw new NotFoundException('Ресурс не найден');
        }
        if (resource.criticalResource && !change.requestedApprovalRequired) {
          throw new ConflictException(
            'Для критического ресурса обязательное согласование нельзя отключить',
          );
        }

        const updated = await resourceRepository.update(
          { code: resource.code },
          {
            approvalRequired: change.requestedApprovalRequired,
            approvalPolicyLocked: true,
          },
        );
        if (updated.affected !== 1) {
          throw new NotFoundException('Ресурс не найден');
        }
      }

      change.status = decision;
      change.decidedAt = new Date();
      change.decidedBy = context.actor.username;
      change.decisionComment = comment?.trim() || null;
      await repository.save(change);
      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode:
            decision === 'APPROVED'
              ? 'RESOURCE_APPROVAL_POLICY_APPROVED'
              : 'RESOURCE_APPROVAL_POLICY_REJECTED',
          resultCode: decision === 'APPROVED' ? 'ALLOW' : 'DENY',
          severityCode: 'WARN',
          actionCode: 'update_resource',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: change.resourceCode,
          ipAddress: context.ipAddress,
        },
        manager,
      );
      return change;
    });
    if (decision === 'APPROVED') {
      await this.accessSessionService.closeResourceSessions(
        change.resourceCode,
      );
    }
    return change;
  }

  async cancel(
    id: string,
    context: ChangeContext,
  ): Promise<ResourcePolicyChange> {
    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(ResourcePolicyChange);
      const change = await repository.findOneBy({ id });
      if (!change) {
        throw new NotFoundException('Заявка изменения политики не найдена');
      }
      if (change.status !== 'PENDING') {
        throw new ConflictException('Заявка изменения политики уже обработана');
      }
      if (change.requestedBy !== context.actor.username) {
        throw new ForbiddenException(
          'Отозвать заявку может только её инициатор',
        );
      }

      change.status = 'CANCELLED';
      change.decidedAt = new Date();
      change.decidedBy = context.actor.username;
      change.decisionComment = 'Заявка отозвана инициатором';
      await repository.save(change);
      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'RESOURCE_APPROVAL_POLICY_CANCELLED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'update_resource',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: change.resourceCode,
          ipAddress: context.ipAddress,
        },
        manager,
      );
      return change;
    });
  }
}
