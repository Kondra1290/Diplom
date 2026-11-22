import {
  BadRequestException,
  ConflictException,
  Injectable,
  Logger,
  NotFoundException,
  OnModuleDestroy,
  OnModuleInit,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import type { LdapUserIdentity } from '../ldap/ldap.service';
import type { CreateTrustedDeviceEnrollmentRequestDto } from './dto/trusted-device.dto';
import { TrustedDeviceEnrollment } from './trusted-device-enrollment.entity';
import { TrustedDeviceEnrollmentPackageService } from './trusted-device-enrollment-package.service';
import {
  TrustedDeviceEnrollmentRequest,
  type TrustedDeviceEnrollmentRequestStatus,
} from './trusted-device-enrollment-request.entity';
import { TrustedDeviceEnrollmentService } from './trusted-device-enrollment.service';

interface ActionContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

export interface TrustedDevicePackageDownload {
  buffer: Buffer;
  sha256: string;
  filename: string;
}

const ENROLLMENT_APPROVAL_TTL_MS = 5 * 60 * 1000;

@Injectable()
export class TrustedDeviceEnrollmentRequestService
  implements OnModuleInit, OnModuleDestroy
{
  private readonly logger = new Logger(
    TrustedDeviceEnrollmentRequestService.name,
  );
  private expirationTimer?: NodeJS.Timeout;

  constructor(
    @InjectRepository(TrustedDeviceEnrollmentRequest)
    private readonly requests: Repository<TrustedDeviceEnrollmentRequest>,
    private readonly dataSource: DataSource,
    private readonly enrollments: TrustedDeviceEnrollmentService,
    private readonly packages: TrustedDeviceEnrollmentPackageService,
    private readonly audit: AuditService,
  ) {}

  onModuleInit(): void {
    const expire = () => {
      void this.expireApprovedRequests().catch((error: unknown) => {
        this.logger.error(
          `Не удалось завершить просроченные регистрации доверенных рабочих мест: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      });
    };
    expire();
    this.expirationTimer = setInterval(expire, 1_000);
    this.expirationTimer.unref();
  }

  onModuleDestroy(): void {
    if (this.expirationTimer) clearInterval(this.expirationTimer);
  }

  async list(
    status?: TrustedDeviceEnrollmentRequestStatus,
  ): Promise<TrustedDeviceEnrollmentRequest[]> {
    await this.expireApprovedRequests();
    return this.requests.find({
      where: status ? { status } : {},
      order: { requestedAt: 'DESC' },
      take: 250,
    });
  }

  async create(
    input: CreateTrustedDeviceEnrollmentRequestDto,
    context: ActionContext,
  ): Promise<TrustedDeviceEnrollmentRequest> {
    const request = await this.requests.save(
      this.requests.create({
        deviceName: input.name.trim(),
        platform: input.platform,
        validityDays: input.validityDays,
        justification: input.justification.trim(),
        inventoryNumber: input.inventoryNumber?.trim() || null,
        status: 'PENDING',
        requestedBy: context.actor.username,
        decidedBy: null,
        decidedAt: null,
        decisionComment: null,
        enrollmentId: null,
        enrollment: null,
        packageIssuedAt: null,
        packageSha256: null,
        completedAt: null,
        failureMessage: null,
      }),
    );
    await this.audit.record({
      correlationId: request.id,
      eventTypeCode: 'TRUSTED_DEVICE_ENROLLMENT_REQUESTED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'manage_trusted_device',
      objectTypeCode: 'TRUSTED_DEVICE',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: request.deviceName,
      ipAddress: context.ipAddress,
      message: `Создана заявка на добавление доверенного рабочего места: ${request.justification}`,
    });
    return request;
  }

  async decide(
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    comment: string | undefined,
    context: ActionContext,
  ): Promise<TrustedDeviceEnrollmentRequest> {
    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(TrustedDeviceEnrollmentRequest);
      const request = await repository
        .createQueryBuilder('request')
        .where('request.id = :id', { id })
        .setLock('pessimistic_write')
        .getOne();
      if (!request)
        throw new NotFoundException(
          'Заявка добавления рабочего места не найдена',
        );
      if (request.status !== 'PENDING')
        throw new ConflictException('Заявка уже обработана');
      if (
        request.requestedBy.toLowerCase() ===
        context.actor.username.toLowerCase()
      ) {
        throw new ConflictException('Нельзя согласовать собственную заявку');
      }
      if (decision === 'REJECTED' && !comment?.trim()) {
        throw new BadRequestException('Для отклонения требуется комментарий');
      }
      request.status = decision;
      request.decidedBy = context.actor.username;
      request.decidedAt = new Date();
      request.decisionComment = comment?.trim() || null;
      const saved = await repository.save(request);
      await this.audit.record(
        {
          correlationId: request.id,
          eventTypeCode:
            decision === 'APPROVED'
              ? 'TRUSTED_DEVICE_ENROLLMENT_REQUEST_APPROVED'
              : 'TRUSTED_DEVICE_ENROLLMENT_REQUEST_REJECTED',
          resultCode: decision === 'APPROVED' ? 'ALLOW' : 'DENY',
          severityCode: 'INFO',
          actionCode: 'manage_trusted_device',
          objectTypeCode: 'TRUSTED_DEVICE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: request.deviceName,
          ipAddress: context.ipAddress,
          message:
            decision === 'APPROVED'
              ? 'Добавление доверенного рабочего места согласовано'
              : 'Добавление доверенного рабочего места отклонено',
        },
        manager,
      );
      return saved;
    });
  }

  async cancel(
    id: string,
    context: ActionContext,
  ): Promise<TrustedDeviceEnrollmentRequest> {
    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(TrustedDeviceEnrollmentRequest);
      const request = await repository
        .createQueryBuilder('request')
        .where('request.id = :id', { id })
        .setLock('pessimistic_write')
        .getOne();
      if (!request)
        throw new NotFoundException(
          'Заявка добавления рабочего места не найдена',
        );
      if (request.status !== 'PENDING')
        throw new ConflictException('Отменить можно только ожидающую заявку');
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
      await this.audit.record(
        {
          correlationId: request.id,
          eventTypeCode: 'TRUSTED_DEVICE_ENROLLMENT_REQUEST_CANCELLED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'manage_trusted_device',
          objectTypeCode: 'TRUSTED_DEVICE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: request.deviceName,
          ipAddress: context.ipAddress,
          message:
            'Заявка добавления доверенного рабочего места отменена инициатором',
        },
        manager,
      );
      return saved;
    });
  }

  async issuePackage(
    id: string,
    context: ActionContext,
  ): Promise<TrustedDevicePackageDownload> {
    await this.expireApprovedRequests();
    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(TrustedDeviceEnrollmentRequest);
      const request = await repository
        .createQueryBuilder('request')
        .where('request.id = :id', { id })
        .setLock('pessimistic_write')
        .getOne();
      if (!request)
        throw new NotFoundException(
          'Заявка добавления рабочего места не найдена',
        );
      if (!['APPROVED', 'PACKAGE_ISSUED', 'FAILED'].includes(request.status)) {
        throw new ConflictException(
          'Пакет можно получить только по действующей согласованной заявке',
        );
      }
      if (
        request.requestedBy.toLowerCase() !==
        context.actor.username.toLowerCase()
      ) {
        throw new ConflictException(
          'Скачать пакет может только администратор, создавший заявку',
        );
      }
      if (request.platform !== 'WINDOWS') {
        throw new ConflictException(
          'Автоматическая регистрация пока поддерживает только Windows',
        );
      }
      const reissued = request.status !== 'APPROVED';
      const firstPackageIssuedAt = request.packageIssuedAt;
      if (!request.decidedAt) {
        throw new ConflictException(
          'Для заявки отсутствует время согласования',
        );
      }
      const approvalExpiresAt = new Date(
        request.decidedAt.getTime() + ENROLLMENT_APPROVAL_TTL_MS,
      );
      if (approvalExpiresAt.getTime() <= Date.now()) {
        throw new ConflictException(
          'Пятиминутный срок регистрации после согласования истёк. Создайте и согласуйте новую заявку.',
        );
      }
      if (request.status === 'PACKAGE_ISSUED') {
        if (!request.enrollmentId) {
          throw new ConflictException(
            'Для ранее выданного пакета отсутствует технический билет',
          );
        }
        const enrollmentRepository = manager.getRepository(
          TrustedDeviceEnrollment,
        );
        const previousEnrollment = await enrollmentRepository
          .createQueryBuilder('enrollment')
          .where('enrollment.id = :id', { id: request.enrollmentId })
          .setLock('pessimistic_write')
          .getOne();
        if (!previousEnrollment || previousEnrollment.status !== 'READY') {
          throw new ConflictException(
            'Регистрация по ранее выданному пакету уже началась; повторное скачивание запрещено',
          );
        }
        previousEnrollment.status = 'EXPIRED';
        previousEnrollment.completedAt = new Date();
        previousEnrollment.runSecretHash = null;
        previousEnrollment.reportSecretHash = null;
        previousEnrollment.failureMessage =
          'Одноразовый пакет заменён повторно скачанным пакетом';
        await enrollmentRepository.save(previousEnrollment);
      }
      const ticket = await this.enrollments.create(
        {
          name: request.deviceName,
          validityDays: request.validityDays,
          expiresAt: approvalExpiresAt,
        },
        context,
        manager,
      );
      const bundle = this.packages.create(request, ticket);
      request.status = 'PACKAGE_ISSUED';
      request.enrollmentId = ticket.enrollmentId;
      request.packageIssuedAt = firstPackageIssuedAt ?? new Date();
      request.packageSha256 = bundle.sha256;
      request.completedAt = null;
      request.failureMessage = null;
      await repository.save(request);
      await this.audit.record(
        {
          correlationId: request.id,
          eventTypeCode: 'TRUSTED_DEVICE_ENROLLMENT_PACKAGE_ISSUED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'manage_trusted_device',
          objectTypeCode: 'TRUSTED_DEVICE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: request.deviceName,
          ipAddress: context.ipAddress,
          message: `${reissued ? 'Повторно выдан' : 'Выдан'} автономный пакет SHA-256 ${bundle.sha256}`,
        },
        manager,
      );
      return bundle;
    });
  }

  private async expireApprovedRequests(): Promise<void> {
    await this.dataSource.transaction(async (manager) => {
      await manager.query(
        `UPDATE trusted_devices
            SET status = 'DELETED',
                revoked_at = COALESCE(revoked_at, now()),
                deleted_at = COALESCE(deleted_at, now()),
                proof_challenge_hash = NULL,
                proof_expires_at = NULL
          WHERE status IN ('PENDING_PROOF', 'ACTIVE')
            AND id IN (
              SELECT enrollment.device_id
                FROM trusted_device_enrollments enrollment
                JOIN trusted_device_enrollment_requests request
                  ON request.enrollment_id = enrollment.id
               WHERE request.status IN ('APPROVED', 'PACKAGE_ISSUED', 'FAILED')
                 AND request.decided_at + interval '5 minutes' <= now()
            )`,
      );
      await manager.query(
        `UPDATE trusted_device_enrollment_requests request
            SET status = 'EXPIRED',
                completed_at = now(),
                failure_message = 'Пятиминутный срок регистрации после согласования истёк'
          WHERE request.status IN ('APPROVED', 'PACKAGE_ISSUED', 'FAILED')
            AND request.decided_at + interval '5 minutes' <= now()`,
      );
      await manager.query(
        `UPDATE trusted_device_enrollments enrollment
            SET status = 'EXPIRED',
                completed_at = now(),
                failure_message = 'Пятиминутный срок регистрации после согласования истёк',
                run_secret_hash = NULL,
                report_secret_hash = NULL
           FROM trusted_device_enrollment_requests request
          WHERE request.enrollment_id = enrollment.id
            AND request.status = 'EXPIRED'
            AND request.decided_at + interval '5 minutes' <= now()
            AND enrollment.status IN (
              'READY', 'CERTIFICATE_ISSUED', 'INSTALLATION_PENDING',
              'COMPLETED', 'FAILED'
            )`,
      );
    });
  }
}
