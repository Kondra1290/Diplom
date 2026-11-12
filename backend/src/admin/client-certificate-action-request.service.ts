import { randomUUID } from 'node:crypto';

import {
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from '../auth/certificate-serial';
import { LdapUserIdentity } from '../ldap/ldap.service';
import {
  ClientCertificateAction,
  ClientCertificateActionRequest,
  ClientCertificateActionRequestStatus,
} from './client-certificate-action-request.entity';
import { DemoCertificateAdministrationService } from './certificate-administration.service';

interface ActionContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

@Injectable()
export class ClientCertificateActionRequestService {
  constructor(
    @InjectRepository(ClientCertificateActionRequest)
    private readonly requests: Repository<ClientCertificateActionRequest>,
    private readonly dataSource: DataSource,
    private readonly certificates: DemoCertificateAdministrationService,
    private readonly auditService: AuditService,
  ) {}

  list(
    status?: ClientCertificateActionRequestStatus,
  ): Promise<ClientCertificateActionRequest[]> {
    return this.requests.find({
      where: status ? { status } : {},
      order: { requestedAt: 'DESC' },
      take: 250,
    });
  }

  async request(
    serialNumber: string,
    action: ClientCertificateAction,
    context: ActionContext,
  ): Promise<ClientCertificateActionRequest> {
    const normalizedSerial = normalizeCertificateSerialNumber(serialNumber);
    const certificate = (
      await this.certificates.findKnownDemoCertificates()
    ).find((item) => item.serialNumber === normalizedSerial);
    if (!certificate || !certificate.commonName) {
      throw new NotFoundException('Программный сертификат не найден');
    }
    const actionAllowed =
      action === 'RESTORE'
        ? certificate.status === 'SUSPENDED'
        : certificate.status === 'ACTIVE';
    if (!actionAllowed) {
      throw new ConflictException(
        action === 'SUSPEND'
          ? 'Приостановить можно только действующий сертификат'
          : action === 'RESTORE'
            ? 'Восстановить можно только приостановленный сертификат'
            : 'Отозвать можно только действующий сертификат',
      );
    }
    if (
      certificate.commonName.trim().toLowerCase() ===
      context.actor.username.trim().toLowerCase()
    ) {
      throw new ConflictException(
        'Администратор не может изменять состояние собственного сертификата',
      );
    }

    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(ClientCertificateActionRequest);
      if (
        await repository.existsBy({
          certificateSerial: normalizedSerial,
          status: 'PENDING',
        })
      ) {
        throw new ConflictException(
          'По сертификату уже ожидается решение согласующего',
        );
      }
      const request = await repository.save(
        repository.create({
          certificateSerial: normalizedSerial,
          ownerUsername: certificate.commonName!,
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
          eventTypeCode: 'CLIENT_CERTIFICATE_ACTION_REQUESTED',
          resultCode: 'SUCCESS',
          severityCode: 'WARN',
          actionCode: this.actionCode(action),
          objectTypeCode: 'CLIENT_CERTIFICATE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: certificate.commonName!,
          ipAddress: context.ipAddress,
          message: this.requestMessage(action),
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
  ): Promise<ClientCertificateActionRequest> {
    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(ClientCertificateActionRequest);
      const request = await repository
        .createQueryBuilder('request')
        .where('request.id = :id', { id })
        .setLock('pessimistic_write')
        .getOne();
      if (!request) {
        throw new NotFoundException(
          'Заявка изменения состояния сертификата не найдена',
        );
      }
      if (request.status !== 'PENDING') {
        throw new ConflictException('Заявка уже обработана');
      }
      if (
        request.requestedBy.trim().toLowerCase() ===
        context.actor.username.trim().toLowerCase()
      ) {
        throw new ConflictException('Нельзя согласовать собственную заявку');
      }

      if (decision === 'APPROVED') {
        if (request.action === 'SUSPEND') {
          await this.certificates.suspend(request.certificateSerial, context);
        } else if (request.action === 'RESTORE') {
          await this.certificates.restore(request.certificateSerial, context);
        } else {
          await this.certificates.revoke(request.certificateSerial, context);
        }
      }

      request.status = decision;
      request.decidedBy = context.actor.username;
      request.decidedAt = new Date();
      request.decisionComment = comment?.trim() || null;
      const saved = await repository.save(request);
      await this.auditService.record(
        {
          correlationId: request.id || randomUUID(),
          eventTypeCode:
            decision === 'APPROVED'
              ? 'CLIENT_CERTIFICATE_ACTION_APPROVED'
              : 'CLIENT_CERTIFICATE_ACTION_REJECTED',
          resultCode: decision === 'APPROVED' ? 'ALLOW' : 'DENY',
          severityCode: 'WARN',
          actionCode: this.actionCode(request.action),
          objectTypeCode: 'CLIENT_CERTIFICATE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: request.ownerUsername,
          ipAddress: context.ipAddress,
          message: this.decisionMessage(request.action),
        },
        manager,
      );
      return saved;
    });
  }

  async cancel(
    id: string,
    context: ActionContext,
  ): Promise<ClientCertificateActionRequest> {
    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(ClientCertificateActionRequest);
      const request = await repository
        .createQueryBuilder('request')
        .where('request.id = :id', { id })
        .setLock('pessimistic_write')
        .getOne();
      if (!request) {
        throw new NotFoundException(
          'Заявка изменения состояния сертификата не найдена',
        );
      }
      if (request.status !== 'PENDING') {
        throw new ConflictException('Заявка уже обработана');
      }
      if (
        request.requestedBy.trim().toLowerCase() !==
        context.actor.username.trim().toLowerCase()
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
          eventTypeCode: 'CLIENT_CERTIFICATE_ACTION_CANCELLED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: this.actionCode(request.action),
          objectTypeCode: 'CLIENT_CERTIFICATE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: request.ownerUsername,
          ipAddress: context.ipAddress,
          message: 'Заявка изменения состояния сертификата отменена',
        },
        manager,
      );
      return saved;
    });
  }

  private actionCode(
    action: ClientCertificateAction,
  ): 'suspend_certificate' | 'restore_certificate' | 'revoke_certificate' {
    if (action === 'SUSPEND') return 'suspend_certificate';
    if (action === 'RESTORE') return 'restore_certificate';
    return 'revoke_certificate';
  }

  private requestMessage(action: ClientCertificateAction): string {
    if (action === 'SUSPEND') {
      return 'Запрошено приостановление программного сертификата';
    }
    if (action === 'RESTORE') {
      return 'Запрошено восстановление программного сертификата';
    }
    return 'Запрошен окончательный отзыв программного сертификата';
  }

  private decisionMessage(action: ClientCertificateAction): string {
    if (action === 'SUSPEND') {
      return 'Решение по приостановлению программного сертификата';
    }
    if (action === 'RESTORE') {
      return 'Решение по восстановлению программного сертификата';
    }
    return 'Решение по отзыву программного сертификата';
  }
}
