import {
  createHash,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import {
  ConflictException,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, EntityManager, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { LdapService, type LdapUserIdentity } from '../ldap/ldap.service';
import type { ActivateTrustedDeviceDto } from './dto/trusted-device.dto';
import { TrustedDeviceEnrollment } from './trusted-device-enrollment.entity';
import { TrustedDeviceEnrollmentRequest } from './trusted-device-enrollment-request.entity';
import { TrustedDeviceService } from './trusted-device.service';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

@Injectable()
export class TrustedDeviceEnrollmentService {
  constructor(
    @InjectRepository(TrustedDeviceEnrollment)
    private readonly enrollments: Repository<TrustedDeviceEnrollment>,
    @InjectRepository(TrustedDeviceEnrollmentRequest)
    private readonly enrollmentRequests: Repository<TrustedDeviceEnrollmentRequest>,
    private readonly devices: TrustedDeviceService,
    private readonly ldap: LdapService,
    private readonly audit: AuditService,
    private readonly dataSource: DataSource,
  ) {}

  async create(
    input: { name: string; validityDays: number; expiresAt: Date },
    context: AdministrationContext,
    manager?: EntityManager,
  ) {
    const secret = randomBytes(32).toString('base64url');
    const repository =
      manager?.getRepository(TrustedDeviceEnrollment) ?? this.enrollments;
    const row = await repository.save(
      repository.create({
        deviceId: randomUUID(),
        deviceName: input.name.trim(),
        status: 'READY',
        validityDays: input.validityDays,
        requestedBy: context.actor.username,
        expiresAt: input.expiresAt,
        ticketSecretHash: this.hash(secret),
        ticketConsumedAt: null,
        runSecretHash: null,
        reportSecretHash: null,
        claimedIp: null,
        completedAt: null,
        failureMessage: null,
      }),
    );
    await this.audit.record(
      {
        correlationId: row.id,
        eventTypeCode: 'TRUSTED_DEVICE_ENROLLMENT_TICKET_ISSUED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'manage_trusted_device',
        objectTypeCode: 'TRUSTED_DEVICE',
        actorUsername: context.actor.username,
        actorRole: context.actor.role,
        actorGroups: context.actor.groups,
        objectName: row.deviceName,
        ipAddress: context.ipAddress,
        message: `Выдан одноразовый билет регистрации устройства ${row.deviceId}`,
      },
      manager,
    );
    const caPath = resolve(
      process.cwd(),
      process.env.HTTPS_CA_PATH ?? 'certs/ca-cert.pem',
    );
    if (!existsSync(caPath)) throw new ConflictException('HTTPS CA не найден');
    return {
      enrollmentId: row.id,
      enrollmentSecret: secret,
      deviceId: row.deviceId,
      deviceName: row.deviceName,
      validityDays: row.validityDays,
      expiresAt: row.expiresAt,
      agentApiUrl: this.agentUrl(),
      deviceMtlsUrl: this.deviceMtlsUrl(),
      serverCaBase64: readFileSync(caPath).toString('base64'),
    };
  }

  async submitCsr(
    id: string,
    secret: string,
    csrPem: string,
    localAgentCsrPem: string,
    ipAddress?: string,
  ) {
    const row = await this.loadSensitive(id);
    this.requireReady(row, secret);
    const actor = await this.ldap.findIdentity(row.requestedBy);
    const localAgent = await this.devices.issueLocalAgentServerCertificate(
      localAgentCsrPem,
      row.validityDays,
    );
    const issued = await this.devices.issueCertificate(
      {
        deviceId: row.deviceId,
        name: row.deviceName,
        platform: 'WINDOWS',
        assuranceLevel: 'TPM_DECLARED',
        csrPem,
        validityDays: row.validityDays,
      },
      { actor, ipAddress },
    );
    const runSecret = randomBytes(32).toString('base64url');
    row.status = 'CERTIFICATE_ISSUED';
    row.ticketConsumedAt = new Date();
    row.ticketSecretHash = this.hash(randomBytes(32).toString('base64url'));
    row.runSecretHash = this.hash(runSecret);
    row.claimedIp = this.normalizeIp(ipAddress);
    await this.enrollments.save(row);
    return {
      ...issued,
      localAgentCertificate: localAgent.certificate,
      localAgentCertificateChain: localAgent.certificateChain,
      localAgentCertificateSerial: localAgent.certificateSerial,
      runSecret,
    };
  }

  async complete(
    id: string,
    secret: string,
    proof: ActivateTrustedDeviceDto,
    ipAddress?: string,
  ) {
    const row = await this.loadSensitive(id);
    if (
      row.status !== 'CERTIFICATE_ISSUED' ||
      row.expiresAt.getTime() <= Date.now() ||
      !row.runSecretHash ||
      !this.matches(secret, row.runSecretHash) ||
      row.claimedIp !== this.normalizeIp(ipAddress)
    ) {
      throw new UnauthorizedException(
        'Сеанс регистрации устройства недействителен',
      );
    }
    const actor = await this.ldap.findIdentity(row.requestedBy);
    const device = await this.devices.verifyEnrollmentProof(
      row.deviceId,
      proof,
    );
    const request = await this.enrollmentRequests.findOneBy({
      enrollmentId: row.id,
    });
    const reportSecret = request ? randomBytes(32).toString('base64url') : null;
    row.status = 'INSTALLATION_PENDING';
    row.completedAt = null;
    row.runSecretHash = null;
    row.reportSecretHash = reportSecret ? this.hash(reportSecret) : null;
    await this.enrollments.save(row);
    return { ...device, reportSecret };
  }

  async reportInstalled(
    id: string,
    secret: string,
    ipAddress?: string,
  ): Promise<{ status: 'COMPLETED' }> {
    const row = await this.loadSensitive(id);
    if (
      row.status !== 'INSTALLATION_PENDING' ||
      row.expiresAt.getTime() <= Date.now() ||
      !row.reportSecretHash ||
      !this.matches(secret, row.reportSecretHash) ||
      row.claimedIp !== this.normalizeIp(ipAddress)
    ) {
      throw new UnauthorizedException(
        'Отчёт регистрации устройства недействителен',
      );
    }
    const request = await this.enrollmentRequests.findOneBy({
      enrollmentId: id,
    });
    if (!request || request.status !== 'PACKAGE_ISSUED') {
      throw new ConflictException(
        'Заявка регистрации не ожидает отчёт установки',
      );
    }
    request.status = 'COMPLETED';
    request.completedAt = new Date();
    request.failureMessage = null;
    row.status = 'COMPLETED';
    row.completedAt = request.completedAt;
    row.reportSecretHash = null;
    const actor = await this.ldap.findIdentity(row.requestedBy);
    await this.dataSource.transaction(async (manager) => {
      await this.devices.activateVerifiedEnrollment(
        row.deviceId,
        { actor, ipAddress },
        manager,
      );
      await manager.getRepository(TrustedDeviceEnrollment).save(row);
      await manager.getRepository(TrustedDeviceEnrollmentRequest).save(request);
      await this.audit.record(
        {
          correlationId: request.id,
          eventTypeCode: 'TRUSTED_DEVICE_ENROLLMENT_COMPLETED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'manage_trusted_device',
          objectTypeCode: 'TRUSTED_DEVICE',
          actorUsername: `device:${row.deviceId}`,
          objectName: row.deviceName,
          ipAddress,
          message: `Автономная регистрация доверенного рабочего места ${row.deviceId} завершена`,
        },
        manager,
      );
    });
    return { status: 'COMPLETED' };
  }

  async fail(
    id: string,
    secret: string,
    message: string | undefined,
    ipAddress?: string,
  ): Promise<{ status: 'FAILED' }> {
    const row = await this.loadSensitive(id);
    const normalizedIp = this.normalizeIp(ipAddress);
    const authorized =
      (row.status === 'READY' && this.matches(secret, row.ticketSecretHash)) ||
      (row.status === 'CERTIFICATE_ISSUED' &&
        !!row.runSecretHash &&
        this.matches(secret, row.runSecretHash) &&
        row.claimedIp === normalizedIp) ||
      (row.status === 'INSTALLATION_PENDING' &&
        !!row.reportSecretHash &&
        this.matches(secret, row.reportSecretHash) &&
        row.claimedIp === normalizedIp);
    if (!authorized) {
      throw new UnauthorizedException(
        'Отчёт об ошибке регистрации недействителен',
      );
    }
    const failureMessage =
      message?.trim().slice(0, 500) || 'Ошибка на рабочем месте';
    const request = await this.enrollmentRequests.findOneBy({
      enrollmentId: id,
    });
    row.status = 'FAILED';
    row.completedAt = new Date();
    row.runSecretHash = null;
    row.reportSecretHash = null;
    row.failureMessage = failureMessage;
    await this.dataSource.transaction(async (manager) => {
      await manager.getRepository(TrustedDeviceEnrollment).save(row);
      if (request && ['PACKAGE_ISSUED', 'COMPLETED'].includes(request.status)) {
        request.status = 'FAILED';
        request.completedAt = new Date();
        request.failureMessage = failureMessage;
        await manager
          .getRepository(TrustedDeviceEnrollmentRequest)
          .save(request);
        await manager.query(
          `UPDATE trusted_devices
              SET status = 'DELETED',
                  revoked_at = COALESCE(revoked_at, now()),
                  deleted_at = COALESCE(deleted_at, now()),
                  proof_challenge_hash = NULL,
                  proof_expires_at = NULL
            WHERE id = $1
              AND status IN ('PENDING_PROOF', 'ACTIVE')`,
          [row.deviceId],
        );
      }
      await this.audit.record(
        {
          correlationId: request?.id ?? row.id,
          eventTypeCode: 'TRUSTED_DEVICE_ENROLLMENT_FAILED',
          resultCode: 'ERROR',
          severityCode: 'WARN',
          actionCode: 'manage_trusted_device',
          objectTypeCode: 'TRUSTED_DEVICE',
          actorUsername: `device:${row.deviceId}`,
          objectName: row.deviceName,
          ipAddress,
          message: failureMessage,
        },
        manager,
      );
    });
    return { status: 'FAILED' };
  }

  private async loadSensitive(id: string): Promise<TrustedDeviceEnrollment> {
    const row = await this.enrollments
      .createQueryBuilder('enrollment')
      .addSelect([
        'enrollment.ticketSecretHash',
        'enrollment.runSecretHash',
        'enrollment.reportSecretHash',
      ])
      .where('enrollment.id = :id', { id })
      .getOne();
    if (!row)
      throw new NotFoundException('Билет регистрации устройства не найден');
    return row;
  }

  private requireReady(row: TrustedDeviceEnrollment, secret: string): void {
    if (
      row.status !== 'READY' ||
      row.expiresAt.getTime() <= Date.now() ||
      !this.matches(secret, row.ticketSecretHash)
    ) {
      throw new UnauthorizedException(
        'Билет регистрации устройства недействителен или истёк',
      );
    }
  }

  private matches(value: string, expected: string): boolean {
    const actual = Buffer.from(this.hash(value));
    const target = Buffer.from(expected);
    return actual.length === target.length && timingSafeEqual(actual, target);
  }

  private hash(value: string): string {
    return createHash('sha256').update(value, 'utf8').digest('base64url');
  }

  private normalizeIp(value?: string): string | null {
    return value?.replace(/^::ffff:/i, '') ?? null;
  }

  private agentUrl(): string {
    const configured =
      process.env.ENROLLMENT_AGENT_PUBLIC_URL ?? 'https://localhost:3543';
    try {
      const url = new URL(configured);
      if (['localhost', '127.0.0.1'].includes(url.hostname)) {
        const login = process.env.DEVICE_MTLS_USER_LOGIN_URL;
        if (login) url.hostname = new URL(login).hostname;
      }
      return url.toString().replace(/\/$/, '');
    } catch {
      return configured;
    }
  }

  private deviceMtlsUrl(): string {
    const login =
      process.env.DEVICE_MTLS_USER_LOGIN_URL ??
      'https://127.0.0.1:3000/ldap/device-login';
    const url = new URL(login);
    url.port = process.env.DEVICE_MTLS_PORT?.trim() || '3545';
    url.pathname = '/device-auth/start';
    url.search = '';
    url.hash = '';
    return url.toString();
  }
}
