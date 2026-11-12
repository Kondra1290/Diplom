import {
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, LessThanOrEqual, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import { AccessRequest } from './access-request.entity';
import { AccessApproval, AccessApprovalStatus } from './access-approval.entity';

export interface AccessApprovalSummary {
  id: string;
  correlationId: string;
  requesterUsername: string;
  resourceCode: string;
  justification: string;
  status: AccessApprovalStatus;
  requestedAt: string;
  expiresAt: string;
  decidedAt: string | null;
  decidedBy: string | null;
  decisionComment: string | null;
}

@Injectable()
export class AccessApprovalService {
  constructor(
    @InjectRepository(AccessApproval)
    private readonly repository: Repository<AccessApproval>,
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
  ) {}

  async create(
    correlationId: string,
    identity: LdapUserIdentity,
    resource: Resource,
    justification: string,
    ipAddress?: string,
  ): Promise<AccessApprovalSummary> {
    const normalized = justification.trim();
    if (!normalized) {
      throw new ForbiddenException('Укажите обоснование доступа');
    }

    const entity = await this.repository.save({
      correlationId,
      requesterUsername: identity.username,
      resourceCode: resource.code,
      justification: normalized,
      status: 'PENDING',
      expiresAt: new Date(Date.now() + resource.approvalTtlSeconds * 1000),
      decidedAt: null,
      decidedBy: null,
      decisionComment: null,
      consumedAt: null,
    });
    await this.auditService.record({
      correlationId,
      eventTypeCode: 'ACCESS_APPROVAL_REQUESTED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'approve_access',
      actorUsername: identity.username,
      actorRole: identity.role,
      actorGroups: identity.groups,
      objectName: resource.code,
      ipAddress,
    });
    return this.toSummary(entity);
  }

  async listMine(username: string): Promise<AccessApprovalSummary[]> {
    await this.expirePending();
    const rows = await this.repository.find({
      where: { requesterUsername: username.trim().toLowerCase() },
      order: { requestedAt: 'DESC' },
      take: 50,
    });
    return rows.map((row) => this.toSummary(row));
  }

  async listForAdministrator(
    status?: AccessApprovalStatus,
  ): Promise<AccessApprovalSummary[]> {
    await this.expirePending();
    const rows = await this.repository.find({
      where: status ? { status } : {},
      order: { requestedAt: 'DESC' },
      take: 200,
    });
    return rows.map((row) => this.toSummary(row));
  }

  async decide(
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    administrator: LdapUserIdentity,
    comment?: string,
    ipAddress?: string,
  ): Promise<AccessApprovalSummary> {
    await this.expirePending();
    const row = await this.repository.findOneBy({ id });
    if (!row) throw new NotFoundException('Заявка на согласование не найдена');
    if (row.requesterUsername === administrator.username) {
      throw new ForbiddenException(
        'Пользователь не может согласовать собственную заявку',
      );
    }
    const expectedStatus = decision === 'APPROVED' ? 'PENDING' : row.status;
    const canDecide =
      row.status === 'PENDING' ||
      (decision === 'REJECTED' && row.status === 'APPROVED');
    if (!canDecide) {
      throw new ConflictException('Заявка уже обработана или истекла');
    }
    const updated = await this.dataSource.transaction(async (manager) => {
      const approvals = manager.getRepository(AccessApproval);
      const changed = await approvals.update(
        { id, status: expectedStatus },
        {
          status: decision,
          decidedAt: new Date(),
          decidedBy: administrator.username,
          decisionComment: comment?.trim() || null,
        },
      );
      if (changed.affected !== 1)
        throw new ConflictException('Состояние заявки изменилось');

      if (decision === 'REJECTED') {
        await manager
          .getRepository(AccessRequest)
          .update(
            { correlationId: row.correlationId, status: 'AWAITING_APPROVAL' },
            { status: 'DENIED', decidedAt: new Date() },
          );
      }

      await this.auditService.record(
        {
          correlationId: row.correlationId,
          eventTypeCode:
            decision === 'APPROVED'
              ? 'ACCESS_APPROVAL_APPROVED'
              : 'ACCESS_APPROVAL_REJECTED',
          resultCode: decision === 'APPROVED' ? 'ALLOW' : 'DENY',
          severityCode: decision === 'APPROVED' ? 'INFO' : 'WARN',
          actionCode: 'approve_access',
          actorUsername: administrator.username,
          actorRole: administrator.role,
          actorGroups: administrator.groups,
          objectName: row.resourceCode,
          ipAddress,
          message:
            decision === 'REJECTED' && row.status === 'APPROVED'
              ? 'Ранее выданное разрешение отозвано до создания доступа'
              : undefined,
        },
        manager,
      );
      return (await approvals.findOneBy({ id }))!;
    });
    return this.toSummary(updated);
  }

  async consume(
    id: string,
    username: string,
    resourceCode: string,
  ): Promise<void> {
    const row = await this.repository.findOneBy({ id });
    if (
      !row ||
      row.requesterUsername !== username ||
      row.resourceCode !== resourceCode
    ) {
      throw new ForbiddenException('Согласование не относится к этому запросу');
    }
    if (row.status === 'CONSUMED') {
      throw new ConflictException('Согласование уже использовано');
    }
    if (row.status !== 'APPROVED' || row.expiresAt.getTime() <= Date.now()) {
      throw new ForbiddenException(
        'Согласование не одобрено или срок действия истёк',
      );
    }
    await this.dataSource.transaction(async (manager) => {
      const changed = await manager
        .getRepository(AccessApproval)
        .update(
          { id, status: 'APPROVED' },
          { status: 'CONSUMED', consumedAt: new Date() },
        );
      if (changed.affected !== 1)
        throw new ConflictException('Согласование уже использовано');
      await manager
        .getRepository(AccessRequest)
        .update(
          { correlationId: row.correlationId, status: 'AWAITING_APPROVAL' },
          { status: 'CLOSED', decidedAt: new Date() },
        );
      await this.auditService.record(
        {
          correlationId: row.correlationId,
          eventTypeCode: 'ACCESS_APPROVAL_CONSUMED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'approve_access',
          actorUsername: username,
          objectName: resourceCode,
        },
        manager,
      );
    });
  }

  private async expirePending(): Promise<void> {
    const now = new Date();
    const expired = await this.repository.find({
      where: [
        { status: 'PENDING', expiresAt: LessThanOrEqual(now) },
        { status: 'APPROVED', expiresAt: LessThanOrEqual(now) },
      ],
    });
    for (const row of expired) {
      await this.dataSource.transaction(async (manager) => {
        const changed = await manager
          .getRepository(AccessApproval)
          .update(
            { id: row.id, status: row.status },
            { status: 'EXPIRED', decidedAt: row.decidedAt ?? now },
          );
        if (changed.affected !== 1) return;
        await manager
          .getRepository(AccessRequest)
          .update(
            { correlationId: row.correlationId, status: 'AWAITING_APPROVAL' },
            { status: 'CLOSED', decidedAt: now },
          );
        await this.auditService.record(
          {
            correlationId: row.correlationId,
            eventTypeCode: 'ACCESS_APPROVAL_EXPIRED',
            resultCode: 'DENY',
            severityCode: 'WARN',
            actionCode: 'approve_access',
            actorUsername: row.requesterUsername,
            objectName: row.resourceCode,
          },
          manager,
        );
      });
    }
  }

  private toSummary(row: AccessApproval): AccessApprovalSummary {
    return {
      id: row.id,
      correlationId: row.correlationId,
      requesterUsername: row.requesterUsername,
      resourceCode: row.resourceCode,
      justification: row.justification,
      status: row.status,
      requestedAt: row.requestedAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
      decidedAt: row.decidedAt?.toISOString() ?? null,
      decidedBy: row.decidedBy,
      decisionComment: row.decisionComment,
    };
  }
}
