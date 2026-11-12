import { randomUUID } from 'node:crypto';

import {
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import type { LdapUserIdentity } from '../ldap/ldap.service';
import {
  TrustedDeviceDeletionRequest,
  type TrustedDeviceDeletionRequestStatus,
} from './trusted-device-deletion-request.entity';
import { TrustedDevice } from './trusted-device.entity';

interface ActionContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

@Injectable()
export class TrustedDeviceDeletionRequestService {
  constructor(
    @InjectRepository(TrustedDeviceDeletionRequest)
    private readonly requests: Repository<TrustedDeviceDeletionRequest>,
    @InjectRepository(TrustedDevice)
    private readonly devices: Repository<TrustedDevice>,
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
  ) {}

  list(
    status?: TrustedDeviceDeletionRequestStatus,
  ): Promise<TrustedDeviceDeletionRequest[]> {
    return this.requests.find({
      where: status ? { status } : {},
      order: { requestedAt: 'DESC' },
      take: 250,
    });
  }

  async request(
    deviceId: string,
    context: ActionContext,
  ): Promise<TrustedDeviceDeletionRequest> {
    const device = await this.devices.findOneBy({ id: deviceId });
    if (!device || device.status === 'DELETED') {
      throw new NotFoundException('Доверенное рабочее место не найдено');
    }
    if (await this.requests.existsBy({ deviceId, status: 'PENDING' })) {
      throw new ConflictException(
        'Для этого рабочего места уже ожидается решение по заявке удаления',
      );
    }

    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(TrustedDeviceDeletionRequest);
      const request = await repository.save(
        repository.create({
          deviceId,
          device,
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
          eventTypeCode: 'TRUSTED_DEVICE_DELETION_REQUESTED',
          resultCode: 'SUCCESS',
          severityCode: 'WARN',
          actionCode: 'manage_trusted_device',
          objectTypeCode: 'TRUSTED_DEVICE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: device.name,
          ipAddress: context.ipAddress,
          message: `Запрошено удаление доверенного рабочего места ${device.id}`,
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
  ): Promise<TrustedDeviceDeletionRequest> {
    return this.dataSource.transaction(async (manager) => {
      const requestRepository = manager.getRepository(
        TrustedDeviceDeletionRequest,
      );
      const request = await requestRepository
        .createQueryBuilder('request')
        .innerJoinAndSelect('request.device', 'device')
        .where('request.id = :id', { id })
        .setLock('pessimistic_write')
        .getOne();
      if (!request) {
        throw new NotFoundException(
          'Заявка удаления доверенного рабочего места не найдена',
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
        const deviceRepository = manager.getRepository(TrustedDevice);
        const device = await deviceRepository
          .createQueryBuilder('device')
          .where('device.id = :id', { id: request.deviceId })
          .setLock('pessimistic_write')
          .getOne();
        if (!device || device.status === 'DELETED') {
          throw new NotFoundException('Доверенное рабочее место не найдено');
        }

        const deletedAt = new Date();
        device.status = 'DELETED';
        device.deletedAt = deletedAt;
        device.revokedAt ??= deletedAt;
        device.proofChallengeHash = null;
        device.proofExpiresAt = null;
        await deviceRepository.save(device);
        request.device = device;

        await manager.query(
          `UPDATE trusted_device_sessions
              SET revoked_at = COALESCE(revoked_at, now())
            WHERE device_id = $1
              AND revoked_at IS NULL`,
          [device.id],
        );
        await manager.query(
          `UPDATE trusted_device_auth_grants
              SET consumed_at = COALESCE(consumed_at, now())
            WHERE device_id = $1
              AND consumed_at IS NULL`,
          [device.id],
        );
        await manager.query(
          `UPDATE software_certificate_enrollments
              SET status = 'FAILED',
                  completed_at = now(),
                  failure_message = 'Доверенное рабочее место удалено до завершения установки'
            WHERE trusted_device_id = $1
              AND status IN ('READY', 'CLAIMED', 'CERTIFICATE_ISSUED')`,
          [device.id],
        );
        await manager.query(
          `UPDATE trusted_device_enrollments
              SET status = 'FAILED',
                  completed_at = now(),
                  failure_message = 'Регистрация отменена: доверенное рабочее место удалено'
            WHERE device_id = $1
              AND status IN ('READY', 'CERTIFICATE_ISSUED')`,
          [device.id],
        );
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
              ? 'TRUSTED_DEVICE_DELETION_APPROVED'
              : 'TRUSTED_DEVICE_DELETION_REJECTED',
          resultCode: decision === 'APPROVED' ? 'ALLOW' : 'DENY',
          severityCode: 'WARN',
          actionCode: 'manage_trusted_device',
          objectTypeCode: 'TRUSTED_DEVICE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: request.device.name,
          ipAddress: context.ipAddress,
          message:
            decision === 'APPROVED'
              ? `Удаление доверенного рабочего места ${request.deviceId} согласовано и выполнено`
              : `Удаление доверенного рабочего места ${request.deviceId} отклонено`,
        },
        manager,
      );
      return saved;
    });
  }

  async cancel(
    id: string,
    context: ActionContext,
  ): Promise<TrustedDeviceDeletionRequest> {
    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(TrustedDeviceDeletionRequest);
      const request = await repository
        .createQueryBuilder('request')
        .innerJoinAndSelect('request.device', 'device')
        .where('request.id = :id', { id })
        .setLock('pessimistic_write')
        .getOne();
      if (!request) {
        throw new NotFoundException(
          'Заявка удаления доверенного рабочего места не найдена',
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
          eventTypeCode: 'TRUSTED_DEVICE_DELETION_CANCELLED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'manage_trusted_device',
          objectTypeCode: 'TRUSTED_DEVICE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: request.device.name,
          ipAddress: context.ipAddress,
          message: `Заявка удаления доверенного рабочего места ${request.deviceId} отменена инициатором`,
        },
        manager,
      );
      return saved;
    });
  }
}
