import {
  Injectable,
  Logger,
  OnApplicationBootstrap,
  ServiceUnavailableException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, IsNull, LessThan, Not, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import { AccessRequest, AccessRequestStatus } from './access-request.entity';

@Injectable()
export class AccessRequestService implements OnApplicationBootstrap {
  private readonly logger = new Logger(AccessRequestService.name);

  constructor(
    @InjectRepository(AccessRequest)
    private readonly accessRequestRepository: Repository<AccessRequest>,
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
  ) {}

  async onApplicationBootstrap(): Promise<void> {
    const recovered = await this.recoverStaleRequests();
    const closedSessions = await this.recoverAbandonedSessions();

    if (recovered > 0) {
      this.logger.warn(
        `Recovered ${recovered} stale pending access request(s).`,
      );
    }

    if (closedSessions > 0) {
      this.logger.warn(
        `Closed ${closedSessions} access session(s) lost during a previous backend shutdown.`,
      );
    }
  }

  async createPending(
    correlationId: string,
    resource: Resource,
    actorUsername: string,
    action: string,
    ipAddress?: string,
    certificateSerial?: string,
  ): Promise<void> {
    try {
      await this.accessRequestRepository.save({
        correlationId,
        resource,
        actorUsername,
        actorRole: null,
        actorGroups: null,
        action,
        status: 'PENDING',
        ipAddress: ipAddress ?? null,
        certificateSerial: certificateSerial ?? null,
        sessionId: null,
        managedAccountId: null,
        connectorType: null,
        sessionOpenedAt: null,
        sessionClosedAt: null,
        terminationReason: null,
        activityCount: 0,
        errorCount: 0,
        lastActivityAt: null,
        decidedAt: null,
      });
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось зарегистрировать заявку на доступ',
      );
    }
  }

  async setIdentity(
    correlationId: string,
    identity: LdapUserIdentity,
  ): Promise<void> {
    await this.update(correlationId, {
      actorUsername: identity.username,
      actorRole: identity.role,
      actorGroups: identity.groups.join(','),
    });
  }

  async setStatus(
    correlationId: string,
    status: AccessRequestStatus,
  ): Promise<void> {
    await this.update(correlationId, {
      status,
      decidedAt: ['PENDING', 'AWAITING_APPROVAL'].includes(status)
        ? null
        : new Date(),
    });
  }

  async setSessionDetails(
    correlationId: string,
    sessionId: string,
    resource: Resource,
  ): Promise<void> {
    await this.update(correlationId, {
      sessionId,
      managedAccountId: resource.credentialReferenceId,
      connectorType: resource.connectorType,
      sessionOpenedAt: new Date(),
    });
  }

  async recordSessionActivity(
    correlationId: string,
    failed: boolean,
  ): Promise<void> {
    const result = await this.accessRequestRepository
      .createQueryBuilder()
      .update(AccessRequest)
      .set({
        activityCount: () => 'activity_count + 1',
        errorCount: failed ? () => 'error_count + 1' : () => 'error_count',
        lastActivityAt: new Date(),
      })
      .where('correlation_id = :correlationId', { correlationId })
      .andWhere('status = :status', { status: 'ACTIVE' })
      .execute();

    if (result.affected !== 1) {
      throw new ServiceUnavailableException(
        'Не удалось обновить сводку активности сессии',
      );
    }
  }

  async listSessionAccountability(limit = 200): Promise<AccessRequest[]> {
    return this.accessRequestRepository.find({
      where: { sessionId: Not(IsNull()) },
      order: { requestedAt: 'DESC' },
      take: Math.min(500, Math.max(1, limit)),
    });
  }

  async recoverStaleRequests(maximumAgeMinutes = 5): Promise<number> {
    const cutoff = new Date(Date.now() - maximumAgeMinutes * 60_000);

    try {
      return await this.dataSource.transaction(async (entityManager) => {
        const repository = entityManager.getRepository(AccessRequest);
        const staleRequests = await repository.find({
          where: {
            status: 'PENDING',
            requestedAt: LessThan(cutoff),
          },
        });
        let recovered = 0;

        for (const request of staleRequests) {
          const updateResult = await repository.update(
            { correlationId: request.correlationId, status: 'PENDING' },
            {
              status: 'ERROR',
              decidedAt: new Date(),
              terminationReason: 'REQUEST_RECOVERY',
            },
          );

          if (updateResult.affected !== 1) {
            continue;
          }

          await this.auditService.record(
            {
              correlationId: request.correlationId,
              eventTypeCode: 'ACCESS_REQUEST_RECOVERED',
              resultCode: 'ERROR',
              severityCode: 'WARN',
              actionCode: 'recover_request',
              actorUsername: request.actorUsername,
              actorRole: request.actorRole ?? undefined,
              actorGroups: request.actorGroups
                ? request.actorGroups.split(',').filter(Boolean)
                : undefined,
              objectName: request.resource.code,
              ipAddress: request.ipAddress ?? undefined,
              message:
                'Зависший запрос завершён после прерывания предыдущего процесса',
            },
            entityManager,
          );
          recovered += 1;
        }

        return recovered;
      });
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось восстановить зависшие заявки на доступ',
      );
    }
  }

  async recoverAbandonedSessions(): Promise<number> {
    try {
      return await this.dataSource.transaction(async (entityManager) => {
        const repository = entityManager.getRepository(AccessRequest);
        const activeRequests = await repository.find({
          where: { status: 'ACTIVE' },
        });
        let recovered = 0;

        for (const request of activeRequests) {
          const updateResult = await repository.update(
            { correlationId: request.correlationId, status: 'ACTIVE' },
            {
              status: 'CLOSED',
              decidedAt: new Date(),
              sessionClosedAt: new Date(),
              terminationReason: 'BACKEND_RESTART',
            },
          );

          if (updateResult.affected !== 1) {
            continue;
          }

          await this.recordSessionFinalization(
            request,
            'SESSION_EXPIRED',
            'Сессия закрыта после перезапуска backend; данные сессии в памяти утрачены',
            entityManager,
          );
          recovered += 1;
        }

        return recovered;
      });
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось восстановить состояние сессий доступа',
      );
    }
  }

  async finalizeActiveSession(
    correlationId: string,
    eventType: 'SESSION_CLOSED' | 'SESSION_EXPIRED',
  ): Promise<void> {
    try {
      await this.dataSource.transaction(async (entityManager) => {
        const repository = entityManager.getRepository(AccessRequest);
        const request = await repository.findOne({
          where: { correlationId, status: 'ACTIVE' },
        });

        if (!request) {
          throw new Error('Active access request was not found');
        }

        const updateResult = await repository.update(
          { correlationId, status: 'ACTIVE' },
          {
            status: 'CLOSED',
            decidedAt: new Date(),
            sessionClosedAt: new Date(),
            terminationReason:
              eventType === 'SESSION_EXPIRED' ? 'TTL_EXPIRED' : 'USER_CLOSED',
          },
        );

        if (updateResult.affected !== 1) {
          throw new Error('Active access request changed concurrently');
        }

        await this.recordSessionFinalization(
          request,
          eventType,
          undefined,
          entityManager,
        );
      });
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось завершить сессию доступа',
      );
    }
  }

  private async update(
    correlationId: string,
    changes: Partial<AccessRequest>,
  ): Promise<void> {
    try {
      const result = await this.accessRequestRepository.update(
        { correlationId },
        changes,
      );

      if (result.affected !== 1) {
        throw new Error('Access request was not found');
      }
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось обновить состояние заявки на доступ',
      );
    }
  }

  private async recordSessionFinalization(
    request: AccessRequest,
    eventType: 'SESSION_CLOSED' | 'SESSION_EXPIRED',
    message: string | undefined,
    entityManager: Parameters<AuditService['record']>[1],
  ): Promise<void> {
    await this.auditService.record(
      {
        correlationId: request.correlationId,
        sessionId: request.sessionId ?? undefined,
        eventTypeCode: eventType,
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'close_session',
        actorUsername: request.actorUsername,
        actorRole: request.actorRole ?? undefined,
        actorGroups: request.actorGroups
          ? request.actorGroups.split(',').filter(Boolean)
          : undefined,
        objectName: request.resource.code,
        ipAddress: request.ipAddress ?? undefined,
        message,
      },
      entityManager,
    );
  }
}
