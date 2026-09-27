import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import {
  createHash,
  randomBytes,
  timingSafeEqual,
  verify as verifySignature,
  X509Certificate,
} from 'node:crypto';
import { DataSource, In, LessThanOrEqual, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from '../auth/certificate-serial';
import { normalizeClientIp } from '../auth/administrator-station-binding.service';
import { VaultService } from '../integrations/vault.service';
import { LdapService, type LdapUserIdentity } from '../ldap/ldap.service';
import type {
  CompleteEnrollmentStationProofDto,
  CreateEnrollmentStationRequestDto,
  SubmitEnrollmentStationCsrDto,
} from './dto/enrollment-station-onboarding.dto';
import {
  EnrollmentStationRequest,
  type EnrollmentStationRequestStatus,
} from './enrollment-station-onboarding.entity';
import { EnrollmentStation } from './token-enrollment.entity';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

export interface EnrollmentStationRequestSummary {
  id: string;
  name: string;
  hostName: string;
  description: string | null;
  status: EnrollmentStationRequestStatus;
  requestedBy: string;
  administratorUsername: string;
  requestedAt: string;
  expiresAt: string;
  requestedValidityDays: number;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
  bootstrapExpiresAt: string | null;
  certificateSerial: string | null;
  certificateNotAfter: string | null;
  stationId: string | null;
  failureCode: string | null;
  failureMessage: string | null;
}

@Injectable()
export class EnrollmentStationOnboardingService {
  constructor(
    @InjectRepository(EnrollmentStationRequest)
    private readonly requests: Repository<EnrollmentStationRequest>,
    @InjectRepository(EnrollmentStation)
    private readonly stations: Repository<EnrollmentStation>,
    private readonly dataSource: DataSource,
    private readonly vaultService: VaultService,
    private readonly auditService: AuditService,
    private readonly ldapService: LdapService,
  ) {}

  async listRequests(): Promise<EnrollmentStationRequestSummary[]> {
    await this.expireRequests();
    const rows = await this.requests.find({
      order: { requestedAt: 'DESC' },
      take: 250,
    });
    return rows.map((row) => this.toSummary(row));
  }

  async createRequest(
    input: CreateEnrollmentStationRequestDto,
    context: AdministrationContext,
  ): Promise<EnrollmentStationRequestSummary> {
    await this.expireRequests();
    const name = input.name.trim().toLowerCase();
    const hostName = input.hostName.trim().toLowerCase();
    const administratorUsername = input.administratorUsername
      .trim()
      .toLowerCase();
    const administrator = await this.ldapService.findIdentity(
      administratorUsername,
    );
    if (!administrator.canManageSystem) {
      throw new ForbiddenException(
        'Закреплённый пользователь должен быть системным администратором',
      );
    }
    if (!/^pam-enrollment-station-[a-z0-9][a-z0-9._-]{0,99}$/.test(name)) {
      throw new BadRequestException(
        'Имя станции должно начинаться с pam-enrollment-station-',
      );
    }
    const openRequest = await this.requests
      .createQueryBuilder('request')
      .where(
        '(lower(request.name) = :name OR lower(request.host_name) = :hostName)',
        { name, hostName },
      )
      .andWhere('request.status IN (:...statuses)', {
        statuses: [
          'PENDING_APPROVAL',
          'APPROVED',
          'BOOTSTRAP_READY',
          'CSR_RECEIVED',
          'CERTIFICATE_ISSUED',
        ],
      })
      .getOne();
    if (openRequest) {
      throw new ConflictException(
        'Для этого имени или компьютера уже существует незавершённая заявка',
      );
    }
    const activeStation = await this.stations
      .createQueryBuilder('station')
      .where('lower(station.name) = :name', { name })
      .andWhere('station.active = true')
      .getOne();
    if (activeStation) {
      throw new ConflictException('Станция с таким именем уже активна');
    }
    const assignedStation = await this.stations
      .createQueryBuilder('station')
      .where('lower(station.administrator_username) = :administratorUsername', {
        administratorUsername,
      })
      .getOne();
    if (assignedStation && assignedStation.name.toLowerCase() !== name) {
      throw new ConflictException(
        `Администратор уже закреплён за станцией ${assignedStation.name}`,
      );
    }
    const row = await this.requests.save({
      name,
      hostName,
      administratorUsername,
      description: input.description?.trim() || null,
      status: 'PENDING_APPROVAL',
      requestedBy: context.actor.username,
      expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
      requestedValidityDays: input.validityDays ?? 365,
      decidedBy: null,
      decidedAt: null,
      decisionComment: null,
      bootstrapCodeHash: null,
      bootstrapExpiresAt: null,
      bootstrapAttempts: 0,
      csrPem: null,
      publicKeyFingerprint: null,
      certificatePem: null,
      certificateChainPem: null,
      certificateSerial: null,
      certificateFingerprint: null,
      certificateNotAfter: null,
      proofChallengeHash: null,
      proofExpiresAt: null,
      station: null,
      completedAt: null,
      failureCode: null,
      failureMessage: null,
    });
    await this.record(
      row,
      'ENROLLMENT_STATION_REQUESTED',
      context,
      'Запрошено добавление удалённой доверенной станции',
    );
    return this.toSummary(row);
  }

  async decide(
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    approver: LdapUserIdentity,
    comment?: string,
    ipAddress?: string,
  ): Promise<EnrollmentStationRequestSummary> {
    await this.expireRequests();
    const row = await this.requests.findOneBy({ id });
    if (!row)
      throw new NotFoundException('Заявка Enrollment Station не найдена');
    if (row.status !== 'PENDING_APPROVAL') {
      throw new ConflictException('Заявка уже обработана или истекла');
    }
    if (row.requestedBy === approver.username) {
      throw new ForbiddenException('Нельзя согласовать собственную заявку');
    }
    row.status = decision;
    row.decidedBy = approver.username;
    row.decidedAt = new Date();
    row.decisionComment = comment?.trim() || null;
    row.completedAt = decision === 'REJECTED' ? new Date() : null;
    const saved = await this.requests.save(row);
    await this.record(
      saved,
      decision === 'APPROVED'
        ? 'ENROLLMENT_STATION_APPROVED'
        : 'ENROLLMENT_STATION_REJECTED',
      { actor: approver, ipAddress },
    );
    return this.toSummary(saved);
  }

  async issueBootstrap(
    id: string,
    context: AdministrationContext,
  ): Promise<{
    request: EnrollmentStationRequestSummary;
    bootstrapCode: string;
    bootstrapExpiresAt: string;
    bootstrapUrl: string;
  }> {
    await this.expireRequests();
    const row = await this.loadSensitiveRequest(id);
    if (!['APPROVED', 'BOOTSTRAP_READY'].includes(row.status)) {
      throw new ConflictException(
        'Одноразовый код доступен только для одобренной заявки',
      );
    }
    const bootstrapCode = randomBytes(32).toString('base64url');
    row.status = 'BOOTSTRAP_READY';
    row.bootstrapCodeHash = this.hash(bootstrapCode);
    row.bootstrapExpiresAt = new Date(Date.now() + 10 * 60 * 1000);
    row.bootstrapAttempts = 0;
    row.failureCode = null;
    row.failureMessage = null;
    const saved = await this.requests.save(row);
    await this.record(
      saved,
      'ENROLLMENT_STATION_BOOTSTRAP_ISSUED',
      context,
      'Одноразовый код действует 10 минут и показывается только один раз',
    );
    return {
      request: this.toSummary(saved),
      bootstrapCode,
      bootstrapExpiresAt: row.bootstrapExpiresAt.toISOString(),
      bootstrapUrl:
        process.env.STATION_BOOTSTRAP_PUBLIC_URL?.trim() ||
        'https://localhost:3443',
    };
  }

  async cancelRequest(
    id: string,
    context: AdministrationContext,
  ): Promise<EnrollmentStationRequestSummary> {
    const row = await this.loadSensitiveRequest(id);
    if (
      ![
        'PENDING_APPROVAL',
        'APPROVED',
        'BOOTSTRAP_READY',
        'CSR_RECEIVED',
        'CERTIFICATE_ISSUED',
      ].includes(row.status)
    ) {
      throw new ConflictException('Эту заявку уже нельзя отменить');
    }
    row.status = 'CANCELLED';
    row.bootstrapCodeHash = null;
    row.proofChallengeHash = null;
    row.completedAt = new Date();
    const saved = await this.requests.save(row);
    await this.record(
      saved,
      'ENROLLMENT_STATION_ONBOARDING_CANCELLED',
      context,
    );
    return this.toSummary(saved);
  }

  async submitCsr(
    id: string,
    bootstrapCode: string,
    input: SubmitEnrollmentStationCsrDto,
    ipAddress?: string,
  ): Promise<{
    certificate: string;
    certificateChain: string;
    challenge: string;
    request: EnrollmentStationRequestSummary;
  }> {
    const row = await this.loadSensitiveRequest(id);
    await this.requireBootstrap(row, bootstrapCode);
    if (row.status !== 'BOOTSTRAP_READY') {
      throw new ConflictException('CSR для этой заявки уже был обработан');
    }
    const csr = input.csrPem?.trim();
    if (
      !csr ||
      !/^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----[\s\S]+-----END (?:NEW )?CERTIFICATE REQUEST-----$/.test(
        csr,
      )
    ) {
      throw new BadRequestException('CSR должен быть PEM-запросом PKCS#10');
    }
    const claimed = await this.requests
      .createQueryBuilder()
      .update()
      .set({ status: 'CSR_RECEIVED', csrPem: csr })
      .where('id = :id', { id })
      .andWhere('status = :status', { status: 'BOOTSTRAP_READY' })
      .andWhere('bootstrap_expires_at > now()')
      .execute();
    if (claimed.affected !== 1) {
      throw new ConflictException('Заявка уже обрабатывается другим агентом');
    }
    const claimedRow = await this.loadSensitiveRequest(id);
    try {
      const issued = await this.vaultService.signEnrollmentStationCertificate(
        csr,
        claimedRow.name,
        claimedRow.requestedValidityDays,
      );
      const certificate = new X509Certificate(issued.certificate);
      if (this.readCommonName(certificate.subject) !== claimedRow.name) {
        throw new BadRequestException(
          'Vault PKI выпустил сертификат станции с неожиданным CN',
        );
      }
      if (
        certificate.publicKey.asymmetricKeyType !== 'rsa' ||
        (certificate.publicKey.asymmetricKeyDetails?.modulusLength ?? 0) < 3072
      ) {
        throw new BadRequestException(
          'Сертификат станции должен использовать RSA-ключ не короче 3072 бит',
        );
      }
      if (!certificate.keyUsage?.includes('1.3.6.1.5.5.7.3.2')) {
        throw new BadRequestException(
          'Сертификат станции не содержит назначение Client Authentication',
        );
      }
      const challenge = randomBytes(32);
      const publicKeyDer = certificate.publicKey.export({
        type: 'spki',
        format: 'der',
      });
      claimedRow.status = 'CERTIFICATE_ISSUED';
      claimedRow.publicKeyFingerprint = createHash('sha256')
        .update(publicKeyDer)
        .digest('base64url');
      claimedRow.certificatePem = issued.certificate;
      claimedRow.certificateChainPem = [issued.issuingCa, ...issued.caChain]
        .filter(Boolean)
        .join('\n');
      claimedRow.certificateSerial = normalizeCertificateSerialNumber(
        certificate.serialNumber,
      );
      claimedRow.certificateFingerprint = certificate.fingerprint256
        .replaceAll(':', '')
        .toUpperCase();
      claimedRow.certificateNotAfter = issued.expiresAt;
      claimedRow.proofChallengeHash = this.hashBuffer(challenge);
      claimedRow.proofExpiresAt = new Date(Date.now() + 5 * 60 * 1000);
      const saved = await this.requests.save(claimedRow);
      await this.auditService.record({
        correlationId: saved.id,
        eventTypeCode: 'ENROLLMENT_STATION_CSR_ACCEPTED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'enroll_station',
        objectTypeCode: 'ENROLLMENT_STATION',
        actorUsername: `station-bootstrap:${saved.id}`,
        objectName: saved.name,
        ipAddress,
        message: 'CSR подписан отдельной ограниченной ролью Vault PKI',
      });
      return {
        certificate: issued.certificate,
        certificateChain: claimedRow.certificateChainPem,
        challenge: challenge.toString('base64'),
        request: this.toSummary(saved),
      };
    } catch (error: unknown) {
      await this.requests.update(
        { id, status: 'CSR_RECEIVED' },
        {
          status: 'BOOTSTRAP_READY',
          csrPem: null,
          failureCode: 'STATION_CERTIFICATE_ISSUANCE_FAILED',
          failureMessage:
            error instanceof Error
              ? error.message.slice(0, 500)
              : 'Не удалось выпустить сертификат станции',
        },
      );
      throw error;
    }
  }

  async completeProof(
    id: string,
    bootstrapCode: string,
    input: CompleteEnrollmentStationProofDto,
    ipAddress?: string,
  ): Promise<EnrollmentStationRequestSummary> {
    const row = await this.loadSensitiveRequest(id);
    await this.requireBootstrap(row, bootstrapCode);
    if (row.status !== 'CERTIFICATE_ISSUED') {
      throw new ConflictException('Сертификат станции ещё не выпущен');
    }
    if (!row.proofExpiresAt || row.proofExpiresAt.getTime() <= Date.now()) {
      throw new UnauthorizedException('Срок проверочного challenge истёк');
    }
    if (!row.proofChallengeHash || !row.certificatePem) {
      throw new ConflictException('Отсутствует проверочный challenge');
    }
    const challenge = Buffer.from(input.challenge ?? '', 'base64');
    const signature = Buffer.from(input.signature ?? '', 'base64');
    if (!this.safeEqual(this.hashBuffer(challenge), row.proofChallengeHash)) {
      throw new UnauthorizedException('Предъявлен неизвестный challenge');
    }
    const certificate = new X509Certificate(row.certificatePem);
    if (
      !verifySignature('sha256', challenge, certificate.publicKey, signature)
    ) {
      throw new UnauthorizedException(
        'Станция не подтвердила владение закрытым ключом',
      );
    }
    if (!row.certificateSerial || !row.certificateNotAfter) {
      throw new ConflictException('Метаданные сертификата станции неполны');
    }

    const saved = await this.dataSource.transaction(async (manager) => {
      const stationRepository = manager.getRepository(EnrollmentStation);
      let station = await stationRepository
        .createQueryBuilder('station')
        .where('lower(station.name) = :name', { name: row.name })
        .getOne();
      if (station?.active) {
        throw new ConflictException('Станция с таким именем уже активна');
      }
      if (station) {
        station.certificateSerial = row.certificateSerial!;
        station.administratorUsername = row.administratorUsername;
        station.registeredIpAddress = normalizeClientIp(ipAddress) || null;
        station.active = true;
        station.disabledAt = null;
        station = await stationRepository.save(station);
      } else {
        station = await stationRepository.save({
          name: row.name,
          certificateSerial: row.certificateSerial!,
          active: true,
          createdBy: row.requestedBy,
          administratorUsername: row.administratorUsername,
          registeredIpAddress: normalizeClientIp(ipAddress) || null,
          disabledAt: null,
        });
      }
      row.station = station;
      row.status = 'ACTIVE';
      row.completedAt = new Date();
      row.bootstrapCodeHash = null;
      row.proofChallengeHash = null;
      row.bootstrapExpiresAt = null;
      row.proofExpiresAt = null;
      const updated = await manager
        .getRepository(EnrollmentStationRequest)
        .save(row);
      await this.auditService.record(
        {
          correlationId: row.id,
          eventTypeCode: 'ENROLLMENT_STATION_ACTIVATED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'enroll_station',
          objectTypeCode: 'ENROLLMENT_STATION',
          actorUsername: `station-bootstrap:${row.id}`,
          objectName: row.name,
          ipAddress,
          message: 'Владение локальным закрытым ключом станции подтверждено',
        },
        manager,
      );
      return updated;
    });
    return this.toSummary(saved);
  }

  private async requireBootstrap(
    row: EnrollmentStationRequest,
    bootstrapCode: string,
  ): Promise<void> {
    if (
      !row.bootstrapCodeHash ||
      !row.bootstrapExpiresAt ||
      row.bootstrapExpiresAt.getTime() <= Date.now() ||
      !['BOOTSTRAP_READY', 'CSR_RECEIVED', 'CERTIFICATE_ISSUED'].includes(
        row.status,
      )
    ) {
      throw new UnauthorizedException(
        'Одноразовое разрешение недействительно или истекло',
      );
    }
    if (!this.safeEqual(this.hash(bootstrapCode), row.bootstrapCodeHash)) {
      const attempts = Math.min(row.bootstrapAttempts + 1, 5);
      const exhausted = attempts >= 5;
      await this.requests.update(
        { id: row.id },
        {
          bootstrapAttempts: attempts,
          ...(exhausted
            ? {
                status: 'FAILED' as const,
                bootstrapCodeHash: null,
                completedAt: new Date(),
                failureCode: 'BOOTSTRAP_ATTEMPTS_EXHAUSTED',
                failureMessage:
                  'Превышено число попыток ввода одноразового кода',
              }
            : {}),
        },
      );
      throw new UnauthorizedException('Одноразовый код неверен');
    }
  }

  private async loadSensitiveRequest(
    id: string,
  ): Promise<EnrollmentStationRequest> {
    const row = await this.requests
      .createQueryBuilder('request')
      .leftJoinAndSelect('request.station', 'station')
      .addSelect([
        'request.bootstrapCodeHash',
        'request.csrPem',
        'request.certificatePem',
        'request.certificateChainPem',
        'request.proofChallengeHash',
      ])
      .where('request.id = :id', { id })
      .getOne();
    if (!row)
      throw new NotFoundException('Заявка Enrollment Station не найдена');
    return row;
  }

  private async expireRequests(): Promise<void> {
    const now = new Date();
    await this.requests.update(
      {
        status: In(['PENDING_APPROVAL', 'APPROVED']),
        expiresAt: LessThanOrEqual(now),
      },
      { status: 'EXPIRED', completedAt: now },
    );
    await this.requests.update(
      {
        status: 'BOOTSTRAP_READY',
        bootstrapExpiresAt: LessThanOrEqual(now),
      },
      {
        status: 'APPROVED',
        bootstrapCodeHash: null,
        bootstrapExpiresAt: null,
        bootstrapAttempts: 0,
      },
    );
    await this.requests.update(
      {
        status: 'CERTIFICATE_ISSUED',
        proofExpiresAt: LessThanOrEqual(now),
      },
      {
        status: 'FAILED',
        bootstrapCodeHash: null,
        proofChallengeHash: null,
        completedAt: now,
        failureCode: 'PROOF_EXPIRED',
        failureMessage: 'Истёк срок подтверждения владения ключом станции',
      },
    );
  }

  private async record(
    row: EnrollmentStationRequest,
    eventTypeCode:
      | 'ENROLLMENT_STATION_REQUESTED'
      | 'ENROLLMENT_STATION_APPROVED'
      | 'ENROLLMENT_STATION_REJECTED'
      | 'ENROLLMENT_STATION_BOOTSTRAP_ISSUED'
      | 'ENROLLMENT_STATION_ONBOARDING_CANCELLED',
    context: AdministrationContext,
    message?: string,
  ): Promise<void> {
    await this.auditService.record({
      correlationId: row.id,
      eventTypeCode,
      resultCode:
        eventTypeCode === 'ENROLLMENT_STATION_REJECTED' ? 'DENY' : 'SUCCESS',
      severityCode:
        eventTypeCode === 'ENROLLMENT_STATION_REJECTED' ||
        eventTypeCode === 'ENROLLMENT_STATION_ONBOARDING_CANCELLED'
          ? 'WARN'
          : 'INFO',
      actionCode: 'enroll_station',
      objectTypeCode: 'ENROLLMENT_STATION',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: row.name,
      ipAddress: context.ipAddress,
      message,
    });
  }

  private hash(value: string): string {
    return createHash('sha256').update(value, 'utf8').digest('base64url');
  }

  private hashBuffer(value: Buffer): string {
    return createHash('sha256').update(value).digest('base64url');
  }

  private safeEqual(left: string, right: string): boolean {
    const leftBuffer = Buffer.from(left, 'utf8');
    const rightBuffer = Buffer.from(right, 'utf8');
    return (
      leftBuffer.length === rightBuffer.length &&
      timingSafeEqual(leftBuffer, rightBuffer)
    );
  }

  private readCommonName(subject: string): string | undefined {
    return subject
      .split(/\r?\n/)
      .find((part) => part.startsWith('CN='))
      ?.slice(3)
      .trim()
      .toLowerCase();
  }

  private toSummary(
    row: EnrollmentStationRequest,
  ): EnrollmentStationRequestSummary {
    return {
      id: row.id,
      name: row.name,
      hostName: row.hostName,
      description: row.description,
      status: row.status,
      requestedBy: row.requestedBy,
      administratorUsername: row.administratorUsername,
      requestedAt: row.requestedAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
      requestedValidityDays: row.requestedValidityDays,
      decidedBy: row.decidedBy,
      decidedAt: row.decidedAt?.toISOString() ?? null,
      decisionComment: row.decisionComment,
      bootstrapExpiresAt: row.bootstrapExpiresAt?.toISOString() ?? null,
      certificateSerial: row.certificateSerial,
      certificateNotAfter: row.certificateNotAfter?.toISOString() ?? null,
      stationId: row.station?.id ?? null,
      failureCode: row.failureCode,
      failureMessage: row.failureMessage,
    };
  }
}
