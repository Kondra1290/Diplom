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
  randomUUID,
  verify as verifySignature,
  X509Certificate,
} from 'node:crypto';
import { DataSource, In, LessThanOrEqual, Repository } from 'typeorm';

import { AccessSessionService } from '../access/access-session.service';
import { AuditService } from '../audit/audit.service';
import {
  HardwareToken,
  HardwareTokenStatus,
} from '../auth/hardware-token.entity';
import { normalizeCertificateSerialNumber } from '../auth/certificate-serial';
import { DemoCertificateRegistryService } from '../auth/demo-certificate-registry.service';
import { VaultService } from '../integrations/vault.service';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import {
  AuthorizeEnrollmentStationDto,
  CompleteTokenProofDto,
  CreateTokenEnrollmentDto,
  RegisterEnrollmentStationDto,
  SubmitTokenCsrDto,
} from './dto/token-enrollment.dto';
import {
  EnrollmentStation,
  TokenEnrollmentRequest,
  TokenEnrollmentStatus,
} from './token-enrollment.entity';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

const SUPPORTED_TOKEN_ADAPTERS = new Map([
  [
    'aktiv rutoken csp v1.0',
    {
      manufacturer: 'aktiv',
      model: 'rutoken lite',
      assuranceLevel: 'REMOVABLE_KEY_CONTAINER',
    } as const,
  ],
]);

export interface TokenEnrollmentSummary {
  id: string;
  username: string;
  operation: string;
  status: TokenEnrollmentStatus;
  requestedBy: string;
  requestedAt: string;
  expiresAt: string;
  requestedValidityDays: number;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
  station: { id: string; name: string } | null;
  manufacturer: string | null;
  model: string | null;
  deviceSerial: string | null;
  providerName: string | null;
  assuranceLevel: string | null;
  certificateSerial: string | null;
  certificateNotAfter: string | null;
  tokenId: string | null;
  failureCode: string | null;
  failureMessage: string | null;
}

@Injectable()
export class TokenEnrollmentService {
  constructor(
    @InjectRepository(TokenEnrollmentRequest)
    private readonly requests: Repository<TokenEnrollmentRequest>,
    @InjectRepository(EnrollmentStation)
    private readonly stations: Repository<EnrollmentStation>,
    @InjectRepository(HardwareToken)
    private readonly tokens: Repository<HardwareToken>,
    private readonly dataSource: DataSource,
    private readonly ldapService: LdapService,
    private readonly auditService: AuditService,
    private readonly vaultService: VaultService,
    private readonly accessSessions: AccessSessionService,
    private readonly demoCertificates: DemoCertificateRegistryService,
  ) {}

  async listRequests(
    status?: TokenEnrollmentStatus,
    administratorUsername?: string,
  ): Promise<TokenEnrollmentSummary[]> {
    await this.expireRequests();
    const query = this.requests
      .createQueryBuilder('request')
      .leftJoinAndSelect('request.station', 'station')
      .orderBy('request.requested_at', 'DESC')
      .take(250);
    if (status) query.andWhere('request.status = :status', { status });
    if (administratorUsername) {
      query.andWhere(
        '(lower(request.requested_by) = :administratorUsername OR lower(station.administrator_username) = :administratorUsername)',
        { administratorUsername: administratorUsername.toLowerCase() },
      );
    }
    const rows = await query.getMany();
    return rows.map((row) => this.toSummary(row));
  }

  async listTokens(): Promise<HardwareToken[]> {
    return this.tokens.find({ order: { createdAt: 'DESC' } });
  }

  async listStations(): Promise<EnrollmentStation[]> {
    return this.stations.find({
      order: { createdAt: 'DESC' },
    });
  }

  async registerStation(
    input: RegisterEnrollmentStationDto,
    context: AdministrationContext,
  ): Promise<EnrollmentStation> {
    const serial = normalizeCertificateSerialNumber(input.certificateSerial);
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
    const assignedStation = await this.stations
      .createQueryBuilder('station')
      .where('lower(station.administrator_username) = :administratorUsername', {
        administratorUsername,
      })
      .andWhere('station.certificate_serial != :serial', { serial })
      .getOne();
    if (assignedStation) {
      throw new ConflictException(
        `Администратор уже закреплён за станцией ${assignedStation.name}`,
      );
    }
    const existing = await this.stations.findOneBy({
      certificateSerial: serial,
    });
    let saved: EnrollmentStation;
    if (existing) {
      existing.name = input.name.trim();
      existing.administratorUsername = administratorUsername;
      existing.active = true;
      existing.disabledAt = null;
      saved = await this.stations.save(existing);
    } else {
      saved = await this.stations.save({
        name: input.name.trim(),
        certificateSerial: serial,
        active: true,
        createdBy: context.actor.username,
        administratorUsername,
        registeredIpAddress: null,
        disabledAt: null,
      });
    }
    await this.auditService.record({
      correlationId: randomUUID(),
      eventTypeCode: 'TOKEN_ENROLLMENT_STATION_REGISTERED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'enroll_hardware_token',
      objectTypeCode: 'TOKEN_ENROLLMENT',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: saved.name,
      ipAddress: context.ipAddress,
      message: `Enrollment Station зарегистрирована с сертификатом ${serial}`,
    });
    return saved;
  }

  async createRequest(
    input: CreateTokenEnrollmentDto,
    context: AdministrationContext,
  ): Promise<TokenEnrollmentSummary> {
    const username = input.username.trim().toLowerCase();
    await this.ldapService.findIdentity(username);
    await this.assertHardwareAuthenticationCanBeAssigned(username);
    await this.expireRequests();
    const open = await this.requests.exists({
      where: {
        username,
        status: In([
          'PENDING_APPROVAL',
          'APPROVED',
          'READY_FOR_ENROLLMENT',
          'CSR_RECEIVED',
          'CERTIFICATE_ISSUED',
          'FIRST_USE_PENDING',
        ]),
      },
    });
    if (open) {
      throw new ConflictException(
        'Для пользователя уже существует незавершённая регистрация токена',
      );
    }
    const row = await this.requests.save({
      username,
      operation: input.operation ?? 'NEW',
      status: 'PENDING_APPROVAL',
      requestedBy: context.actor.username,
      expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
      requestedValidityDays: input.validityDays ?? 365,
      decidedBy: null,
      decidedAt: null,
      decisionComment: null,
      station: null,
      stationAuthorizedAt: null,
      stationAuthorizationExpiresAt: null,
      manufacturer: null,
      model: null,
      deviceSerial: null,
      providerName: null,
      containerId: null,
      assuranceLevel: null,
      csrPem: null,
      publicKeyFingerprint: null,
      certificatePem: null,
      certificateChainPem: null,
      certificateSerial: null,
      certificateFingerprint: null,
      certificateNotAfter: null,
      proofChallengeHash: null,
      proofExpiresAt: null,
      token: null,
      completedAt: null,
      failureCode: null,
      failureMessage: null,
    });
    await this.auditService.record({
      correlationId: row.id,
      eventTypeCode: 'TOKEN_ENROLLMENT_REQUESTED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'enroll_hardware_token',
      objectTypeCode: 'TOKEN_ENROLLMENT',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: username,
      ipAddress: context.ipAddress,
      message: `Создана заявка ${row.operation} на регистрацию аппаратного токена`,
    });
    return this.toSummary(row);
  }

  async disableStation(
    id: string,
    context: AdministrationContext,
  ): Promise<EnrollmentStation> {
    const station = await this.stations.findOneBy({ id });
    if (!station) {
      throw new NotFoundException('Enrollment Station не найдена');
    }
    this.requireStationAdministrator(station, context.actor.username);
    station.active = false;
    station.disabledAt = new Date();
    const saved = await this.stations.save(station);
    await this.requests
      .createQueryBuilder()
      .update()
      .set({
        status: 'APPROVED',
        station: null,
        stationAuthorizedAt: null,
        stationAuthorizationExpiresAt: null,
      })
      .where('station_id = :id', { id })
      .andWhere('status = :status', { status: 'READY_FOR_ENROLLMENT' })
      .execute();
    await this.auditService.record({
      correlationId: randomUUID(),
      eventTypeCode: 'TOKEN_ENROLLMENT_STATION_DISABLED',
      resultCode: 'SUCCESS',
      severityCode: 'WARN',
      actionCode: 'enroll_hardware_token',
      objectTypeCode: 'TOKEN_ENROLLMENT',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: station.name,
      ipAddress: context.ipAddress,
    });
    return saved;
  }

  async decide(
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    approver: LdapUserIdentity,
    comment?: string,
    ipAddress?: string,
  ): Promise<TokenEnrollmentSummary> {
    await this.expireRequests();
    const row = await this.requests.findOneBy({ id });
    if (!row)
      throw new NotFoundException('Заявка регистрации токена не найдена');
    if (row.status !== 'PENDING_APPROVAL') {
      throw new ConflictException('Заявка уже обработана или истекла');
    }
    if (
      row.requestedBy === approver.username ||
      row.username === approver.username
    ) {
      throw new ForbiddenException(
        'Нельзя согласовать собственную регистрацию токена',
      );
    }
    row.status = decision;
    row.decidedBy = approver.username;
    row.decidedAt = new Date();
    row.decisionComment = comment?.trim() || null;
    const saved = await this.requests.save(row);
    await this.auditService.record({
      correlationId: row.id,
      eventTypeCode:
        decision === 'APPROVED'
          ? 'TOKEN_ENROLLMENT_APPROVED'
          : 'TOKEN_ENROLLMENT_REJECTED',
      resultCode: decision === 'APPROVED' ? 'ALLOW' : 'DENY',
      severityCode: decision === 'APPROVED' ? 'INFO' : 'WARN',
      actionCode: 'enroll_hardware_token',
      objectTypeCode: 'TOKEN_ENROLLMENT',
      actorUsername: approver.username,
      actorRole: approver.role,
      actorGroups: approver.groups,
      objectName: row.username,
      ipAddress,
    });
    return this.toSummary(saved);
  }

  async authorizeStation(
    id: string,
    input: AuthorizeEnrollmentStationDto,
    context: AdministrationContext,
  ): Promise<TokenEnrollmentSummary> {
    const row = await this.requests.findOneBy({ id });
    if (!row)
      throw new NotFoundException('Заявка регистрации токена не найдена');
    if (row.status !== 'APPROVED') {
      throw new ConflictException(
        'Enrollment Station можно запустить только после согласования',
      );
    }
    const station = await this.stations.findOneBy({
      id: input.stationId,
      active: true,
    });
    if (!station)
      throw new NotFoundException('Активная Enrollment Station не найдена');
    this.requireStationAdministrator(station, context.actor.username);
    row.station = station;
    row.stationAuthorizedAt = new Date();
    row.stationAuthorizationExpiresAt = new Date(Date.now() + 10 * 60 * 1000);
    row.status = 'READY_FOR_ENROLLMENT';
    const saved = await this.requests.save(row);
    await this.auditService.record({
      correlationId: row.id,
      eventTypeCode: 'TOKEN_ENROLLMENT_STATION_AUTHORIZED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'enroll_hardware_token',
      objectTypeCode: 'TOKEN_ENROLLMENT',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: row.username,
      ipAddress: context.ipAddress,
      message: `Заявка назначена Enrollment Station ${station.name}`,
    });
    return this.toSummary(saved);
  }

  async cancelRequest(
    id: string,
    context: AdministrationContext,
  ): Promise<TokenEnrollmentSummary> {
    const row = await this.requests.findOneBy({ id });
    if (!row) {
      throw new NotFoundException('Заявка регистрации токена не найдена');
    }
    if (
      row.requestedBy.toLowerCase() !== context.actor.username.toLowerCase() &&
      row.station?.administratorUsername.toLowerCase() !==
        context.actor.username.toLowerCase()
    ) {
      throw new ForbiddenException(
        'Администратор не связан с этой заявкой регистрации токена',
      );
    }
    if (
      !['PENDING_APPROVAL', 'APPROVED', 'READY_FOR_ENROLLMENT'].includes(
        row.status,
      )
    ) {
      throw new ConflictException('Эту заявку уже нельзя безопасно отменить');
    }
    row.status = 'CANCELLED';
    row.station = null;
    row.stationAuthorizedAt = null;
    row.stationAuthorizationExpiresAt = null;
    row.completedAt = new Date();
    const saved = await this.requests.save(row);
    await this.auditService.record({
      correlationId: row.id,
      eventTypeCode: 'TOKEN_ENROLLMENT_CANCELLED',
      resultCode: 'SUCCESS',
      severityCode: 'WARN',
      actionCode: 'enroll_hardware_token',
      objectTypeCode: 'TOKEN_ENROLLMENT',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: row.username,
      ipAddress: context.ipAddress,
    });
    return this.toSummary(saved);
  }

  async nextStationJob(
    stationId: string,
  ): Promise<TokenEnrollmentSummary | null> {
    await this.expireRequests();
    const row = await this.requests
      .createQueryBuilder('request')
      .leftJoinAndSelect('request.station', 'station')
      .where('station.id = :stationId', { stationId })
      .andWhere('request.status = :status', { status: 'READY_FOR_ENROLLMENT' })
      .andWhere('request.station_authorization_expires_at > now()')
      .orderBy('request.station_authorized_at', 'ASC')
      .getOne();
    return row ? this.toSummary(row) : null;
  }

  async submitCsr(
    id: string,
    stationId: string,
    input: SubmitTokenCsrDto,
  ): Promise<{
    certificate: string;
    certificateChain: string;
    challenge: string;
    enrollment: TokenEnrollmentSummary;
  }> {
    const row = await this.loadSensitiveRequest(id);
    this.requireStationState(row, stationId, 'READY_FOR_ENROLLMENT');
    await this.assertHardwareAuthenticationCanBeAssigned(row.username);
    const csr = input.csrPem.trim();
    if (
      !/^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----[\s\S]+-----END (?:NEW )?CERTIFICATE REQUEST-----$/.test(
        csr,
      )
    ) {
      throw new BadRequestException('CSR должен быть PEM-запросом PKCS#10');
    }
    const allowedProviders = new Set(
      (
        process.env.ENROLLMENT_ALLOWED_PROVIDER_NAMES ??
        'Aktiv ruToken CSP v1.0'
      )
        .split(';')
        .map((value) => value.trim().toLowerCase())
        .filter(Boolean),
    );
    const normalizedProvider = input.providerName.trim().toLowerCase();
    const adapter = SUPPORTED_TOKEN_ADAPTERS.get(normalizedProvider);
    if (!allowedProviders.has(normalizedProvider) || !adapter) {
      throw new BadRequestException(
        'Криптопровайдер не входит в разрешённый список Enrollment Agent',
      );
    }
    if (
      input.manufacturer.trim().toLowerCase() !== adapter.manufacturer ||
      input.model.trim().toLowerCase() !== adapter.model ||
      input.assuranceLevel !== adapter.assuranceLevel
    ) {
      throw new BadRequestException(
        'Метаданные устройства не соответствуют выбранному адаптеру Enrollment Agent',
      );
    }
    if (!input.deviceSerial?.trim()) {
      throw new BadRequestException(
        'Для адаптера Рутокен требуется серийный номер физического устройства',
      );
    }
    if (input.deviceSerial) {
      const occupied = await this.tokens.exists({
        where: {
          manufacturer: input.manufacturer.trim(),
          deviceSerial: input.deviceSerial.trim(),
          status: In(['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED']),
        },
      });
      if (occupied && row.operation === 'NEW') {
        throw new ConflictException(
          'Этот физический токен уже имеет активного владельца',
        );
      }
    }

    const claimed = await this.requests
      .createQueryBuilder()
      .update()
      .set({
        status: 'CSR_RECEIVED',
        manufacturer: input.manufacturer.trim(),
        model: input.model.trim(),
        deviceSerial: input.deviceSerial?.trim() || null,
        providerName: input.providerName.trim(),
        containerId: input.containerId.trim(),
        assuranceLevel: input.assuranceLevel,
        csrPem: csr,
      })
      .where('id = :id', { id })
      .andWhere('status = :status', { status: 'READY_FOR_ENROLLMENT' })
      .andWhere('station_id = :stationId', { stationId })
      .andWhere('station_authorization_expires_at > now()')
      .execute();
    if (claimed.affected !== 1) {
      throw new ConflictException(
        'Заявка уже обрабатывается другим экземпляром Enrollment Agent',
      );
    }
    const claimedRow = await this.loadSensitiveRequest(id);

    try {
      const issued = await this.vaultService.signClientCertificate(
        csr,
        claimedRow.username,
        claimedRow.requestedValidityDays,
      );
      const certificate = new X509Certificate(issued.certificate);
      const certificateCn = this.readCommonName(certificate.subject);
      const certificateUsername = this.readPamUsername(
        certificate.subjectAltName,
      );
      if (
        certificateCn !== 'pam-hardware-client.corp.test' ||
        certificateUsername !== claimedRow.username
      ) {
        throw new BadRequestException(
          'Vault PKI выпустил сертификат с неожиданным CN или URI SAN',
        );
      }
      const serial = normalizeCertificateSerialNumber(certificate.serialNumber);
      const certificateFingerprint = certificate.fingerprint256
        .replaceAll(':', '')
        .toUpperCase();
      const publicKeyDer = certificate.publicKey.export({
        type: 'spki',
        format: 'der',
      });
      const publicKeyFingerprint = createHash('sha256')
        .update(publicKeyDer)
        .digest('base64url');
      const challenge = randomBytes(32);
      claimedRow.status = 'CERTIFICATE_ISSUED';
      claimedRow.publicKeyFingerprint = publicKeyFingerprint;
      claimedRow.certificatePem = issued.certificate;
      claimedRow.certificateChainPem = [issued.issuingCa, ...issued.caChain]
        .filter(Boolean)
        .join('\n');
      claimedRow.certificateSerial = serial;
      claimedRow.certificateFingerprint = certificateFingerprint;
      claimedRow.certificateNotAfter = issued.expiresAt;
      claimedRow.proofChallengeHash = createHash('sha256')
        .update(challenge)
        .digest('base64url');
      claimedRow.proofExpiresAt = new Date(Date.now() + 5 * 60 * 1000);
      const saved = await this.requests.save(claimedRow);
      await this.auditService.record({
        correlationId: claimedRow.id,
        eventTypeCode: 'TOKEN_ENROLLMENT_CSR_ACCEPTED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'enroll_hardware_token',
        objectTypeCode: 'TOKEN_ENROLLMENT',
        actorUsername: `enrollment-station:${stationId}`,
        objectName: claimedRow.username,
        message: 'CSR принят и подписан Vault Intermediate CA',
      });
      return {
        certificate: issued.certificate,
        certificateChain: claimedRow.certificateChainPem,
        challenge: challenge.toString('base64'),
        enrollment: this.toSummary(saved),
      };
    } catch (error: unknown) {
      await this.requests.update(
        { id, status: 'CSR_RECEIVED' },
        {
          status: 'READY_FOR_ENROLLMENT',
          csrPem: null,
          failureCode: 'CERTIFICATE_ISSUANCE_FAILED',
          failureMessage:
            error instanceof Error
              ? error.message.slice(0, 500)
              : 'Не удалось выпустить сертификат',
        },
      );
      throw error;
    }
  }

  async completeProof(
    id: string,
    stationId: string,
    input: CompleteTokenProofDto,
  ): Promise<TokenEnrollmentSummary> {
    const row = await this.loadSensitiveRequest(id);
    this.requireStationState(row, stationId, 'CERTIFICATE_ISSUED');
    await this.assertHardwareAuthenticationCanBeAssigned(row.username);
    if (!row.proofExpiresAt || row.proofExpiresAt.getTime() <= Date.now()) {
      throw new UnauthorizedException(
        'Срок proof-of-possession challenge истёк',
      );
    }
    if (!row.proofChallengeHash || !row.certificatePem) {
      throw new ConflictException(
        'Для заявки отсутствует challenge или сертификат',
      );
    }
    const challenge = Buffer.from(input.challenge, 'base64');
    const signature = Buffer.from(input.signature, 'base64');
    const challengeHash = createHash('sha256')
      .update(challenge)
      .digest('base64url');
    if (challengeHash !== row.proofChallengeHash) {
      throw new UnauthorizedException('Предъявлен неизвестный challenge');
    }
    const certificate = new X509Certificate(row.certificatePem);
    if (
      !verifySignature('sha256', challenge, certificate.publicKey, signature)
    ) {
      throw new UnauthorizedException(
        'Токен не подтвердил владение закрытым ключом',
      );
    }
    if (
      !row.manufacturer ||
      !row.model ||
      !row.providerName ||
      !row.containerId ||
      !row.assuranceLevel ||
      !row.publicKeyFingerprint ||
      !row.certificateSerial ||
      !row.certificateFingerprint ||
      !row.certificateNotAfter
    ) {
      throw new ConflictException('Метаданные аппаратного токена неполны');
    }

    const replacedTokens =
      row.operation === 'NEW'
        ? []
        : await this.tokens.find({
            where: {
              ownerUsername: row.username,
              status: In(['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED']),
            },
          });
    if (replacedTokens.length > 0) {
      await this.accessSessions.closeUserSessions(row.username);
    }

    const saved = await this.dataSource.transaction(async (manager) => {
      if (replacedTokens.length > 0) {
        const replacementTime = new Date();
        const tokenRepository = manager.getRepository(HardwareToken);
        for (const replaced of replacedTokens) {
          replaced.status = 'REPLACED';
          replaced.revokedAt = replacementTime;
          await tokenRepository.save(replaced);
        }
      }
      const token = await manager.getRepository(HardwareToken).save({
        ownerUsername: row.username,
        manufacturer: row.manufacturer!,
        model: row.model!,
        deviceSerial: row.deviceSerial,
        providerName: row.providerName!,
        containerId: row.containerId!,
        publicKeyFingerprint: row.publicKeyFingerprint!,
        certificateSerial: row.certificateSerial!,
        certificateFingerprint: row.certificateFingerprint!,
        certificateNotAfter: row.certificateNotAfter!,
        assuranceLevel: row.assuranceLevel!,
        status: 'FIRST_USE_PENDING',
        firstUsedAt: null,
        suspendedAt: null,
        revokedAt: null,
      });
      row.token = token;
      row.status = 'FIRST_USE_PENDING';
      row.completedAt = new Date();
      row.proofChallengeHash = null;
      row.proofExpiresAt = null;
      const updated = await manager
        .getRepository(TokenEnrollmentRequest)
        .save(row);
      await this.auditService.record(
        {
          correlationId: row.id,
          eventTypeCode: 'TOKEN_ENROLLMENT_PROOF_VERIFIED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'enroll_hardware_token',
          objectTypeCode: 'HARDWARE_TOKEN',
          actorUsername: `enrollment-station:${stationId}`,
          objectName: row.username,
          message:
            'Закрытый ключ подтверждён; токен ожидает первого входа владельца',
        },
        manager,
      );
      return updated;
    });
    return this.toSummary(saved);
  }

  async changeTokenStatus(
    tokenId: string,
    action: 'suspend' | 'restore' | 'revoke',
    context: AdministrationContext,
  ): Promise<HardwareToken> {
    const token = await this.tokens.findOneBy({ id: tokenId });
    if (!token) throw new NotFoundException('Аппаратный токен не найден');
    if (action === 'restore' && token.status !== 'SUSPENDED') {
      throw new ConflictException(
        'Восстановить можно только приостановленный токен',
      );
    }
    if (action !== 'restore' && token.status === 'REVOKED') {
      throw new ConflictException('Аппаратный токен уже окончательно отозван');
    }
    const targetStatus: HardwareTokenStatus =
      action === 'suspend'
        ? 'SUSPENDED'
        : action === 'restore'
          ? 'ACTIVE'
          : 'REVOKED';
    await this.accessSessions.closeUserSessions(token.ownerUsername);
    return this.dataSource.transaction(async (manager) => {
      token.status = targetStatus;
      token.suspendedAt = action === 'suspend' ? new Date() : null;
      token.revokedAt = action === 'revoke' ? new Date() : token.revokedAt;
      const saved = await manager.getRepository(HardwareToken).save(token);
      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode:
            action === 'suspend'
              ? 'HARDWARE_TOKEN_SUSPENDED'
              : action === 'restore'
                ? 'HARDWARE_TOKEN_RESTORED'
                : 'HARDWARE_TOKEN_REVOKED',
          resultCode: 'SUCCESS',
          severityCode: action === 'restore' ? 'INFO' : 'WARN',
          actionCode: 'manage_hardware_token',
          objectTypeCode: 'HARDWARE_TOKEN',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: token.ownerUsername,
          ipAddress: context.ipAddress,
        },
        manager,
      );
      return saved;
    });
  }

  private async loadSensitiveRequest(
    id: string,
  ): Promise<TokenEnrollmentRequest> {
    const row = await this.requests
      .createQueryBuilder('request')
      .leftJoinAndSelect('request.station', 'station')
      .leftJoinAndSelect('request.token', 'token')
      .addSelect([
        'request.csrPem',
        'request.certificatePem',
        'request.certificateChainPem',
        'request.proofChallengeHash',
      ])
      .where('request.id = :id', { id })
      .getOne();
    if (!row)
      throw new NotFoundException('Заявка регистрации токена не найдена');
    return row;
  }

  private requireStationState(
    row: TokenEnrollmentRequest,
    stationId: string,
    expected: TokenEnrollmentStatus,
  ): void {
    if (row.station?.id !== stationId) {
      throw new ForbiddenException(
        'Заявка назначена другой Enrollment Station',
      );
    }
    if (row.status !== expected) {
      throw new ConflictException(
        `Операция недоступна в состоянии ${row.status}`,
      );
    }
    if (
      !row.stationAuthorizationExpiresAt ||
      row.stationAuthorizationExpiresAt.getTime() <= Date.now()
    ) {
      throw new UnauthorizedException('Разрешение Enrollment Station истекло');
    }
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
    await this.requests
      .createQueryBuilder()
      .update()
      .set({
        status: 'APPROVED',
        station: null,
        stationAuthorizedAt: null,
        stationAuthorizationExpiresAt: null,
      })
      .where('status = :status', { status: 'READY_FOR_ENROLLMENT' })
      .andWhere('station_authorization_expires_at <= :now', { now })
      .execute();
    const expiredProofs = await this.requests.find({
      where: {
        status: 'CERTIFICATE_ISSUED',
        proofExpiresAt: LessThanOrEqual(now),
      },
    });
    for (const row of expiredProofs) {
      row.status = 'FAILED';
      row.failureCode = 'PROOF_EXPIRED';
      row.failureMessage = 'Истёк срок подтверждения владения закрытым ключом';
      row.completedAt = now;
      row.proofExpiresAt = null;
      await this.requests.save(row);
      await this.auditService.record({
        correlationId: row.id,
        eventTypeCode: 'TOKEN_ENROLLMENT_FAILED',
        resultCode: 'ERROR',
        severityCode: 'WARN',
        actionCode: 'enroll_hardware_token',
        objectTypeCode: 'TOKEN_ENROLLMENT',
        actorUsername: 'system',
        objectName: row.username,
        message: row.failureMessage,
      });
    }
  }

  private async assertHardwareAuthenticationCanBeAssigned(
    username: string,
  ): Promise<void> {
    const existingHardwareBinding = await this.tokens.exists({
      where: {
        ownerUsername: username,
        status: In(['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED']),
      },
    });

    // Existing hardware bindings win during upgrades and replacement flows.
    // This avoids locking an owner out if legacy demo certificate files remain
    // on the server after the token was registered.
    if (existingHardwareBinding) return;

    if (await this.demoCertificates.hasBoundCertificateForUser(username)) {
      throw new ConflictException(
        'Для пользователя привязан демонстрационный программный сертификат. Окончательно отзовите его перед регистрацией аппаратного токена',
      );
    }
  }

  private readCommonName(subject: string): string | undefined {
    return subject
      .split(/\n|,/)
      .map((part) => part.trim())
      .find((part) => part.startsWith('CN='))
      ?.slice(3)
      .trim()
      .toLowerCase();
  }

  private readPamUsername(
    subjectAltName: string | undefined,
  ): string | undefined {
    return subjectAltName
      ?.split(',')
      .map((part) => part.trim())
      .find((part) => part.startsWith('URI:urn:pam:user:'))
      ?.slice('URI:urn:pam:user:'.length)
      .trim()
      .toLowerCase();
  }

  private toSummary(row: TokenEnrollmentRequest): TokenEnrollmentSummary {
    return {
      id: row.id,
      username: row.username,
      operation: row.operation,
      status: row.status,
      requestedBy: row.requestedBy,
      requestedAt: row.requestedAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
      requestedValidityDays: row.requestedValidityDays,
      decidedBy: row.decidedBy,
      decidedAt: row.decidedAt?.toISOString() ?? null,
      decisionComment: row.decisionComment,
      station: row.station
        ? { id: row.station.id, name: row.station.name }
        : null,
      manufacturer: row.manufacturer,
      model: row.model,
      deviceSerial: row.deviceSerial,
      providerName: row.providerName,
      assuranceLevel: row.assuranceLevel,
      certificateSerial: row.certificateSerial,
      certificateNotAfter: row.certificateNotAfter?.toISOString() ?? null,
      tokenId: row.token?.id ?? null,
      failureCode: row.failureCode,
      failureMessage: row.failureMessage,
    };
  }

  private requireStationAdministrator(
    station: EnrollmentStation,
    administratorUsername: string,
  ): void {
    if (
      station.administratorUsername.toLowerCase() !==
      administratorUsername.toLowerCase()
    ) {
      throw new ForbiddenException(
        `Enrollment Station закреплена за администратором ${station.administratorUsername}`,
      );
    }
  }
}
