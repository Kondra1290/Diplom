import { randomUUID } from 'node:crypto';

import {
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, Repository } from 'typeorm';

import { AccessSessionService } from '../access/access-session.service';
import { AuditService } from '../audit/audit.service';
import { HardwareToken } from '../auth/hardware-token.entity';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import {
  HardwareTokenAction,
  HardwareTokenActionRequest,
  HardwareTokenActionRequestStatus,
} from './hardware-token-action-request.entity';

interface ActionContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

@Injectable()
export class HardwareTokenActionRequestService {
  constructor(
    @InjectRepository(HardwareTokenActionRequest)
    private readonly requests: Repository<HardwareTokenActionRequest>,
    @InjectRepository(HardwareToken)
    private readonly tokens: Repository<HardwareToken>,
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
    private readonly accessSessions: AccessSessionService,
    private readonly ldapService: LdapService,
  ) {}

  list(
    status?: HardwareTokenActionRequestStatus,
  ): Promise<HardwareTokenActionRequest[]> {
    return this.requests.find({
      where: status ? { status } : {},
      order: { requestedAt: 'DESC' },
      take: 250,
    });
  }

  async assertNoPending(tokenId: string): Promise<void> {
    if (await this.requests.existsBy({ tokenId, status: 'PENDING' })) {
      throw new ConflictException(
        'Сначала отмените или дождитесь решения по текущей заявке изменения состояния токена',
      );
    }
  }

  async request(
    tokenId: string,
    action: HardwareTokenAction,
    context: ActionContext,
  ): Promise<HardwareTokenActionRequest> {
    const token = await this.tokens.findOneBy({ id: tokenId });
    if (!token) throw new NotFoundException('Аппаратный токен не найден');
    this.assertActionAvailable(token, action);
    await this.assertOwnerExists(token.ownerUsername);

    await this.assertNoPending(tokenId);

    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(HardwareTokenActionRequest);
      const request = await repository.save(
        repository.create({
          tokenId,
          token,
          action,
          status: 'PENDING',
          requestedBy: context.actor.username,
          decidedBy: null,
          decidedAt: null,
          decisionComment: null,
        }),
      );
      await this.auditService.record(
        {
          correlationId: request.id,
          eventTypeCode: 'HARDWARE_TOKEN_ACTION_REQUESTED',
          resultCode: 'SUCCESS',
          severityCode: 'WARN',
          actionCode: 'manage_hardware_token',
          objectTypeCode: 'HARDWARE_TOKEN',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: token.ownerUsername,
          ipAddress: context.ipAddress,
          message:
            action === 'SUSPEND'
              ? 'Запрошено приостановление аппаратного токена'
              : 'Запрошен окончательный отзыв аппаратного токена',
        },
        manager,
      );
      return request;
    });
  }

  async decide(
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    comment: string | undefined,
    context: ActionContext,
  ): Promise<HardwareTokenActionRequest> {
    let ownerUsername: string | undefined;
    const result = await this.dataSource.transaction(async (manager) => {
      const requestRepository = manager.getRepository(
        HardwareTokenActionRequest,
      );
      const request = await requestRepository
        .createQueryBuilder('request')
        .innerJoinAndSelect('request.token', 'token')
        .where('request.id = :id', { id })
        .setLock('pessimistic_write')
        .getOne();
      if (!request) {
        throw new NotFoundException(
          'Заявка изменения состояния токена не найдена',
        );
      }
      if (request.status !== 'PENDING') {
        throw new ConflictException('Заявка уже обработана');
      }
      if (
        request.requestedBy.toLowerCase() ===
        context.actor.username.toLowerCase()
      ) {
        throw new ConflictException('Нельзя согласовать собственную заявку');
      }

      if (decision === 'APPROVED') {
        const token = await manager
          .getRepository(HardwareToken)
          .createQueryBuilder('token')
          .where('token.id = :id', { id: request.tokenId })
          .setLock('pessimistic_write')
          .getOne();
        if (!token) throw new NotFoundException('Аппаратный токен не найден');
        this.assertActionAvailable(token, request.action);
        await this.assertOwnerExists(token.ownerUsername);
        ownerUsername = token.ownerUsername;
        token.status = request.action === 'SUSPEND' ? 'SUSPENDED' : 'REVOKED';
        token.suspendedAt = request.action === 'SUSPEND' ? new Date() : null;
        if (request.action === 'SUSPEND') {
          token.lastSuspendedAt = token.suspendedAt;
        }
        token.revokedAt = request.action === 'REVOKE' ? new Date() : null;
        await manager.getRepository(HardwareToken).save(token);
        if (request.action === 'REVOKE') {
          await manager.query(
            `UPDATE token_enrollment_requests
                SET status = 'CANCELLED',
                    completed_at = now(),
                    failure_code = 'TOKEN_REVOKED',
                    failure_message = 'Аппаратный токен отозван до первого входа владельца'
              WHERE token_id = $1
                AND status = 'FIRST_USE_PENDING'`,
            [token.id],
          );
        }
        request.token = token;
      }

      request.status = decision;
      request.decidedBy = context.actor.username;
      request.decidedAt = new Date();
      request.decisionComment = comment?.trim() || null;
      const saved = await requestRepository.save(request);
      await this.auditService.record(
        {
          correlationId: request.id || randomUUID(),
          eventTypeCode:
            decision === 'APPROVED'
              ? 'HARDWARE_TOKEN_ACTION_APPROVED'
              : 'HARDWARE_TOKEN_ACTION_REJECTED',
          resultCode: decision === 'APPROVED' ? 'ALLOW' : 'DENY',
          severityCode: 'WARN',
          actionCode: 'manage_hardware_token',
          objectTypeCode: 'HARDWARE_TOKEN',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: request.token.ownerUsername,
          ipAddress: context.ipAddress,
          message:
            request.action === 'SUSPEND'
              ? 'Решение по приостановлению аппаратного токена'
              : 'Решение по отзыву аппаратного токена',
        },
        manager,
      );
      return saved;
    });

    if (decision === 'APPROVED' && ownerUsername) {
      await this.accessSessions.closeUserSessions(ownerUsername);
    }
    return result;
  }

  async cancel(
    id: string,
    context: ActionContext,
  ): Promise<HardwareTokenActionRequest> {
    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(HardwareTokenActionRequest);
      const request = await repository
        .createQueryBuilder('request')
        .innerJoinAndSelect('request.token', 'token')
        .where('request.id = :id', { id })
        .setLock('pessimistic_write')
        .getOne();
      if (!request) {
        throw new NotFoundException(
          'Заявка изменения состояния токена не найдена',
        );
      }
      if (request.status !== 'PENDING') {
        throw new ConflictException('Заявка уже обработана');
      }
      if (
        request.requestedBy.toLowerCase() !==
        context.actor.username.toLowerCase()
      ) {
        throw new ConflictException(
          'Отменить заявку может только создавший её администратор',
        );
      }

      request.status = 'CANCELLED';
      request.decidedBy = context.actor.username;
      request.decidedAt = new Date();
      request.decisionComment = 'Отменена инициатором';
      const saved = await repository.save(request);
      await this.auditService.record(
        {
          correlationId: request.id,
          eventTypeCode: 'HARDWARE_TOKEN_ACTION_CANCELLED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'manage_hardware_token',
          objectTypeCode: 'HARDWARE_TOKEN',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: request.token.ownerUsername,
          ipAddress: context.ipAddress,
          message:
            request.action === 'SUSPEND'
              ? 'Заявка на приостановление аппаратного токена отменена инициатором'
              : 'Заявка на окончательный отзыв аппаратного токена отменена инициатором',
        },
        manager,
      );
      return saved;
    });
  }

  private assertActionAvailable(
    token: HardwareToken,
    action: HardwareTokenAction,
  ): void {
    const allowed =
      action === 'SUSPEND'
        ? ['FIRST_USE_PENDING', 'ACTIVE'].includes(token.status)
        : ['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED'].includes(token.status);
    if (!allowed) {
      throw new ConflictException(
        action === 'SUSPEND'
          ? 'Этот токен нельзя приостановить в текущем состоянии'
          : 'Этот токен нельзя отозвать в текущем состоянии',
      );
    }
  }

  private async assertOwnerExists(username: string): Promise<void> {
    const normalizedUsername = username.trim().toLowerCase();
    const existingUsernames = await this.ldapService.findExistingUsernames([
      normalizedUsername,
    ]);
    if (!existingUsernames.has(normalizedUsername)) {
      throw new ConflictException(
        'Нельзя изменить состояние токена: его владелец отсутствует в OpenLDAP',
      );
    }
  }
}
