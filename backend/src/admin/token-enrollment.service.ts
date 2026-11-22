import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  Logger,
  NotFoundException,
  OnModuleDestroy,
  OnModuleInit,
  UnauthorizedException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import {
  createHash,
  randomBytes,
  randomUUID,
  timingSafeEqual,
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
  CompleteTokenProofDto,
  CreateTokenEnrollmentDto,
  SubmitTokenCsrDto,
} from './dto/token-enrollment.dto';
import {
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

const ENROLLMENT_COMPLETION_WINDOW_MS = 15 * 60 * 1000;
const FIRST_USE_ACTIVATION_WINDOW_MS = 10 * 60 * 1000;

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
  activationExpiresAt: string | null;
  decisionComment: string | null;
  enrollmentTicketExpiresAt: string | null;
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

export interface EnrollmentTicketResult {
  enrollment: TokenEnrollmentSummary;
  enrollmentSecret: string;
  expiresAt: string;
  agentApiUrl: string;
  deviceSerial?: string;
}

export interface EnrollmentRunResult {
  enrollment: TokenEnrollmentSummary;
  executionSecret: string;
  expiresAt: string;
}

@Injectable()
export class TokenEnrollmentService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(TokenEnrollmentService.name);
  private expirationTimer?: NodeJS.Timeout;

  constructor(
    @InjectRepository(TokenEnrollmentRequest)
    private readonly requests: Repository<TokenEnrollmentRequest>,
    @InjectRepository(HardwareToken)
    private readonly tokens: Repository<HardwareToken>,
    private readonly dataSource: DataSource,
    private readonly ldapService: LdapService,
    private readonly auditService: AuditService,
    private readonly vaultService: VaultService,
    private readonly accessSessions: AccessSessionService,
    private readonly demoCertificates: DemoCertificateRegistryService,
  ) {}

  onModuleInit(): void {
    this.expirationTimer = setInterval(() => {
      void this.expireRequests().catch((error: unknown) => {
        this.logger.error(
          `Не удалось завершить просроченные регистрации токенов: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      });
    }, 15_000);
    this.expirationTimer.unref();
  }

  onModuleDestroy(): void {
    if (this.expirationTimer) clearInterval(this.expirationTimer);
    this.expirationTimer = undefined;
  }

  async listRequests(
    status?: TokenEnrollmentStatus,
  ): Promise<TokenEnrollmentSummary[]> {
    await this.expireRequests();
    const query = this.requests
      .createQueryBuilder('request')
      .orderBy('request.requested_at', 'DESC')
      .take(250);
    if (status) query.andWhere('request.status = :status', { status });
    const rows = await query.getMany();
    return rows.map((row) => this.toSummary(row));
  }

  async listTokens(): Promise<HardwareToken[]> {
    return this.tokens.find({ order: { createdAt: 'DESC' } });
  }

  async createRequest(
    input: CreateTokenEnrollmentDto,
    context: AdministrationContext,
  ): Promise<TokenEnrollmentSummary> {
    const username = input.username.trim().toLowerCase();
    await this.ldapService.findIdentity(username);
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
      activationExpiresAt: null,
      decisionComment: null,
      enrollmentSecretHash: null,
      enrollmentSecretExpiresAt: null,
      enrollmentSecretAttempts: 0,
      enrollmentSecretConsumedAt: null,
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
    row.activationExpiresAt =
      decision === 'APPROVED'
        ? new Date(row.decidedAt.getTime() + ENROLLMENT_COMPLETION_WINDOW_MS)
        : null;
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

  async issueEnrollmentTicket(
    id: string,
    context: AdministrationContext,
    deviceSerial?: string,
  ): Promise<EnrollmentTicketResult> {
    await this.expireRequests();
    return this.dataSource.transaction(async (manager) => {
      const row = await manager
        .getRepository(TokenEnrollmentRequest)
        .createQueryBuilder('request')
        .leftJoinAndSelect('request.token', 'token')
        .addSelect(['request.enrollmentSecretHash'])
        .where('request.id = :id', { id })
        .setLock('pessimistic_write', undefined, ['request'])
        .getOne();
      if (!row) {
        throw new NotFoundException('Заявка регистрации токена не найдена');
      }
      if (row.status !== 'APPROVED') {
        throw new ConflictException(
          'Скрипт можно скачать только один раз после согласования заявки',
        );
      }
      if (
        row.requestedBy.toLowerCase() !== context.actor.username.toLowerCase()
      ) {
        throw new ForbiddenException(
          'Скачать скрипт может только создавший заявку администратор',
        );
      }
      if (row.operation === 'NEW' && deviceSerial?.trim()) {
        const occupied = await manager
          .getRepository(HardwareToken)
          .createQueryBuilder('token')
          .where('lower(token.manufacturer) = :manufacturer', {
            manufacturer: 'aktiv',
          })
          .andWhere('token.device_serial = :deviceSerial', {
            deviceSerial: deviceSerial.trim(),
          })
          .andWhere('token.status IN (:...statuses)', {
            statuses: ['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED'],
          })
          .getOne();
        if (occupied) {
          throw new ConflictException(
            'Этот физический токен уже зарегистрирован. Для того же носителя выберите «Перевыпуск», для другого носителя пользователя — «Замена».',
          );
        }
      }
      return this.activateEnrollmentTicket(row, context, manager);
    });
  }

  async claimEnrollmentRun(
    id: string,
    enrollmentSecret: string,
    ipAddress?: string,
  ): Promise<EnrollmentRunResult> {
    await this.expireRequests();
    const executionSecret = randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000);
    let saved: TokenEnrollmentRequest;

    await this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(TokenEnrollmentRequest);
      const row = await repository
        .createQueryBuilder('request')
        .leftJoinAndSelect('request.token', 'token')
        .addSelect(['request.enrollmentSecretHash'])
        .where('request.id = :id', { id })
        .setLock('pessimistic_write', undefined, ['request'])
        .getOne();
      await this.requireEnrollmentTicket(
        row ?? undefined,
        enrollmentSecret,
        'READY_FOR_ENROLLMENT',
      );

      row!.enrollmentSecretConsumedAt = new Date();
      row!.enrollmentRunSecretHash = this.hashSecret(executionSecret);
      row!.enrollmentRunClaimedAt = new Date();
      row!.enrollmentRunExpiresAt = expiresAt;
      saved = await repository.save(row!);
    });

    await this.auditService.record({
      correlationId: id,
      eventTypeCode: 'TOKEN_ENROLLMENT_SCRIPT_STARTED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'enroll_hardware_token',
      objectTypeCode: 'TOKEN_ENROLLMENT',
      actorUsername: `enrollment-script:${saved!.requestedBy}`,
      objectName: saved!.username,
      ipAddress,
      message: 'Одноразовый скачанный скрипт запущен; исходный секрет погашен',
    });

    return {
      enrollment: this.toSummary(saved!),
      executionSecret,
      expiresAt: expiresAt.toISOString(),
    };
  }

  async abortEnrollmentRun(
    id: string,
    secret: string,
    failureMessage: string | undefined,
    ipAddress?: string,
  ): Promise<TokenEnrollmentSummary> {
    const row = await this.loadSensitiveRequest(id);
    if (row.enrollmentRunClaimedAt) {
      this.requireEnrollmentRun(row, secret);
    } else {
      await this.requireEnrollmentTicket(row, secret, 'READY_FOR_ENROLLMENT');
    }
    if (
      !['READY_FOR_ENROLLMENT', 'CSR_RECEIVED', 'CERTIFICATE_ISSUED'].includes(
        row.status,
      )
    ) {
      throw new ConflictException(
        'Эту попытку регистрации уже нельзя завершить с ошибкой',
      );
    }

    row.status = 'FAILED';
    row.failureCode = 'DOWNLOADED_SCRIPT_FAILED';
    row.failureMessage =
      failureMessage?.trim().slice(0, 500) ||
      'Скачанный скрипт регистрации завершился с ошибкой';
    row.completedAt = new Date();
    row.enrollmentSecretHash = null;
    row.enrollmentSecretConsumedAt = new Date();
    row.enrollmentRunSecretHash = null;
    row.enrollmentRunExpiresAt = null;
    const saved = await this.requests.save(row);
    await this.auditService.record({
      correlationId: id,
      eventTypeCode: 'TOKEN_ENROLLMENT_SCRIPT_FAILED',
      resultCode: 'ERROR',
      severityCode: 'WARN',
      actionCode: 'enroll_hardware_token',
      objectTypeCode: 'TOKEN_ENROLLMENT',
      actorUsername: `enrollment-script:${row.requestedBy}`,
      objectName: row.username,
      ipAddress,
      message: row.failureMessage,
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
      row.requestedBy.toLowerCase() !== context.actor.username.toLowerCase()
    ) {
      throw new ForbiddenException(
        'Администратор не связан с этой заявкой регистрации токена',
      );
    }
    if (
      ![
        'PENDING_APPROVAL',
        'APPROVED',
        'READY_FOR_ENROLLMENT',
        'FIRST_USE_PENDING',
      ].includes(row.status)
    ) {
      throw new ConflictException('Эту заявку уже нельзя безопасно отменить');
    }
    return this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(TokenEnrollmentRequest);
      const locked = await repository
        .createQueryBuilder('request')
        .leftJoinAndSelect('request.token', 'token')
        .where('request.id = :id', { id })
        .setLock('pessimistic_write', undefined, ['request'])
        .getOne();
      if (
        !locked ||
        ![
          'PENDING_APPROVAL',
          'APPROVED',
          'READY_FOR_ENROLLMENT',
          'FIRST_USE_PENDING',
        ].includes(locked.status)
      ) {
        throw new ConflictException('Эту заявку уже нельзя безопасно отменить');
      }
      if (locked.token?.status === 'FIRST_USE_PENDING') {
        locked.token.status = 'REVOKED';
        locked.token.revokedAt = new Date();
        await manager.getRepository(HardwareToken).save(locked.token);
      }
      locked.status = 'CANCELLED';
      locked.enrollmentSecretHash = null;
      locked.enrollmentSecretExpiresAt = null;
      locked.enrollmentSecretConsumedAt = new Date();
      locked.enrollmentRunSecretHash = null;
      locked.enrollmentRunExpiresAt = null;
      locked.completedAt = new Date();
      locked.failureCode = 'ENROLLMENT_CANCELLED';
      locked.failureMessage =
        locked.token?.status === 'REVOKED'
          ? 'Регистрация отменена до первого входа владельца'
          : null;
      const saved = await repository.save(locked);
      await this.auditService.record(
        {
          correlationId: locked.id,
          eventTypeCode: 'TOKEN_ENROLLMENT_CANCELLED',
          resultCode: 'SUCCESS',
          severityCode: 'WARN',
          actionCode: 'enroll_hardware_token',
          objectTypeCode: 'TOKEN_ENROLLMENT',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: locked.username,
          ipAddress: context.ipAddress,
        },
        manager,
      );
      return this.toSummary(saved);
    });
  }

  async getAgentJob(
    id: string,
    enrollmentSecret: string,
  ): Promise<TokenEnrollmentSummary> {
    await this.expireRequests();
    const row = await this.loadSensitiveRequest(id);
    this.requireEnrollmentRun(row, enrollmentSecret);
    return this.toSummary(row);
  }

  async submitCsr(
    id: string,
    enrollmentSecret: string,
    input: SubmitTokenCsrDto,
    ipAddress?: string,
  ): Promise<{
    certificate: string;
    certificateChain: string;
    challenge: string;
    enrollment: TokenEnrollmentSummary;
  }> {
    await this.expireRequests();
    const row = await this.loadSensitiveRequest(id);
    this.requireEnrollmentRun(row, enrollmentSecret);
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
        'Криптопровайдер не входит в разрешённый список службы регистрации аппаратных токенов',
      );
    }
    if (
      input.manufacturer.trim().toLowerCase() !== adapter.manufacturer ||
      input.model.trim().toLowerCase() !== adapter.model ||
      input.assuranceLevel !== adapter.assuranceLevel
    ) {
      throw new BadRequestException(
        'Метаданные устройства не соответствуют выбранному модулю службы регистрации аппаратных токенов',
      );
    }
    if (!input.deviceSerial?.trim()) {
      throw new BadRequestException(
        'Для адаптера Рутокен требуется серийный номер физического устройства',
      );
    }
    if (input.deviceSerial) {
      const deviceSerial = input.deviceSerial.trim();
      const occupied = await this.tokens
        .createQueryBuilder('token')
        .where('lower(token.manufacturer) = lower(:manufacturer)', {
          manufacturer: input.manufacturer.trim(),
        })
        .andWhere('token.device_serial = :deviceSerial', { deviceSerial })
        .andWhere('token.status IN (:...statuses)', {
          statuses: ['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED'],
        })
        .getOne();
      if (occupied && row.operation === 'NEW') {
        throw new ConflictException(
          'Этот физический токен уже зарегистрирован; используйте перевыпуск или замену',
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
      .andWhere('enrollment_run_secret_hash = :secretHash', {
        secretHash: this.hashSecret(enrollmentSecret),
      })
      .andWhere('enrollment_run_expires_at > now()')
      .andWhere('enrollment_secret_attempts < 5')
      .execute();
    if (claimed.affected !== 1) {
      throw new ConflictException(
        'Заявка уже обрабатывается другим экземпляром службы регистрации аппаратных токенов',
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
        certificateCn !== `${claimedRow.username}.pam-token.corp.test` ||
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
      await this.dataSource.query(
        `INSERT INTO hardware_token_certificate_quarantine (
           certificate_serial,
           enrollment_request_id,
           owner_username
         ) VALUES ($1, $2, $3)
         ON CONFLICT (certificate_serial) DO NOTHING`,
        [serial, claimedRow.id, claimedRow.username],
      );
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
        actorUsername: `enrollment-agent:${claimedRow.requestedBy}`,
        objectName: claimedRow.username,
        ipAddress,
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
    enrollmentSecret: string,
    input: CompleteTokenProofDto,
    ipAddress?: string,
  ): Promise<TokenEnrollmentSummary> {
    await this.expireRequests();
    const row = await this.loadSensitiveRequest(id);
    this.requireEnrollmentRun(row, enrollmentSecret);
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
    if (!this.verifyTokenProof(certificate, challenge, signature)) {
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
    const ownersToClose = new Set<string>();
    if (replacedTokens.length > 0) ownersToClose.add(row.username);
    for (const owner of ownersToClose) {
      await this.accessSessions.closeUserSessions(owner);
    }

    let saved: TokenEnrollmentRequest;
    try {
      saved = await this.dataSource.transaction(async (manager) => {
        const requestRepository = manager.getRepository(TokenEnrollmentRequest);
        const lockedRow = await requestRepository
          .createQueryBuilder('request')
          .addSelect([
            'request.enrollmentRunSecretHash',
            'request.proofChallengeHash',
            'request.certificatePem',
            'request.certificateChainPem',
          ])
          .where('request.id = :id', { id })
          // PostgreSQL cannot lock the nullable side of the LEFT JOIN. Lock only
          // the enrollment request; the source token is loaded and locked below.
          .setLock('pessimistic_write', undefined, ['request'])
          .getOne();
        if (
          !lockedRow ||
          lockedRow.status !== 'CERTIFICATE_ISSUED' ||
          !lockedRow.enrollmentRunSecretHash ||
          !this.safeEqual(
            this.hashSecret(enrollmentSecret),
            lockedRow.enrollmentRunSecretHash,
          ) ||
          !lockedRow.enrollmentRunExpiresAt ||
          lockedRow.enrollmentRunExpiresAt.getTime() <= Date.now() ||
          lockedRow.enrollmentSecretAttempts >= 5
        ) {
          throw new ConflictException(
            'Proof уже обработан или одноразовый билет больше не действует',
          );
        }

        const tokenRepository = manager.getRepository(HardwareToken);
        const lockedReplacedTokens: HardwareToken[] = [];
        let tokenToReuse: HardwareToken | null = null;
        if (lockedRow.operation !== 'NEW') {
          tokenToReuse = await tokenRepository
            .createQueryBuilder('token')
            .where('lower(token.manufacturer) = lower(:manufacturer)', {
              manufacturer: lockedRow.manufacturer,
            })
            .andWhere('token.device_serial = :deviceSerial', {
              deviceSerial: lockedRow.deviceSerial,
            })
            .andWhere('token.status IN (:...statuses)', {
              statuses: ['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED'],
            })
            .setLock('pessimistic_write')
            .getOne();
          if (
            tokenToReuse &&
            tokenToReuse.ownerUsername.toLowerCase() !==
              lockedRow.username.toLowerCase()
          ) {
            throw new ConflictException(
              'Этот физический токен зарегистрирован за другим пользователем',
            );
          }
          const currentBindings = await tokenRepository
            .createQueryBuilder('token')
            .where('token.owner_username = :username', {
              username: lockedRow.username,
            })
            .andWhere('token.status IN (:...statuses)', {
              statuses: ['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED'],
            })
            .setLock('pessimistic_write')
            .getMany();
          lockedReplacedTokens.push(
            ...currentBindings.filter((token) => token.id !== tokenToReuse?.id),
          );
        }
        if (lockedReplacedTokens.length > 0) {
          const replacementTime = new Date();
          for (const replaced of lockedReplacedTokens) {
            replaced.status = 'REPLACED';
            replaced.revokedAt = replacementTime;
            await tokenRepository.save(replaced);
          }
        }
        const affectedTokenIds = [
          tokenToReuse?.id,
          ...lockedReplacedTokens.map((token) => token.id),
        ].filter((tokenId): tokenId is string => Boolean(tokenId));
        if (affectedTokenIds.length > 0) {
          await manager.query(
            `UPDATE hardware_token_action_requests
                SET status = 'CANCELLED',
                    decided_by = 'system:token-reenrollment',
                    decided_at = now(),
                    decision_comment = 'Заявка закрыта: сертификат или привязка физического токена изменены'
              WHERE token_id = ANY($1::uuid[])
                AND status = 'PENDING'`,
            [affectedTokenIds],
          );
        }
        const token = await tokenRepository.save({
          ...(tokenToReuse ?? {}),
          ownerUsername: lockedRow.username,
          manufacturer: lockedRow.manufacturer!,
          model: lockedRow.model!,
          deviceSerial: lockedRow.deviceSerial,
          providerName: lockedRow.providerName!,
          containerId: lockedRow.containerId!,
          publicKeyFingerprint: lockedRow.publicKeyFingerprint!,
          certificateSerial: lockedRow.certificateSerial!,
          certificateFingerprint: lockedRow.certificateFingerprint!,
          certificateNotAfter: lockedRow.certificateNotAfter!,
          certificatePem: lockedRow.certificatePem!,
          certificateChainPem: lockedRow.certificateChainPem ?? '',
          setupChallengeHash: null,
          setupChallengeExpiresAt: null,
          assuranceLevel: row.assuranceLevel!,
          status: 'FIRST_USE_PENDING',
          firstUsedAt: null,
          suspendedAt: null,
          lastSuspendedAt: null,
          lastRestoredAt: null,
          revokedAt: null,
        });
        lockedRow.token = token;
        lockedRow.status = 'FIRST_USE_PENDING';
        lockedRow.completedAt = new Date();
        lockedRow.activationExpiresAt = new Date(
          lockedRow.completedAt.getTime() + FIRST_USE_ACTIVATION_WINDOW_MS,
        );
        lockedRow.proofChallengeHash = null;
        lockedRow.proofExpiresAt = null;
        lockedRow.enrollmentSecretHash = null;
        lockedRow.enrollmentRunSecretHash = null;
        lockedRow.enrollmentRunExpiresAt = null;
        lockedRow.enrollmentSecretExpiresAt = null;
        lockedRow.enrollmentSecretConsumedAt = new Date();
        const updated = await requestRepository.save(lockedRow);
        await this.auditService.record(
          {
            correlationId: lockedRow.id,
            eventTypeCode: 'TOKEN_ENROLLMENT_PROOF_VERIFIED',
            resultCode: 'SUCCESS',
            severityCode: 'INFO',
            actionCode: 'enroll_hardware_token',
            objectTypeCode: 'HARDWARE_TOKEN',
            actorUsername: `enrollment-agent:${lockedRow.requestedBy}`,
            objectName: lockedRow.username,
            ipAddress,
            message:
              'Закрытый ключ подтверждён; токен ожидает первого входа владельца',
          },
          manager,
        );
        return updated;
      });
    } catch (error: unknown) {
      const failureMessage =
        error instanceof Error
          ? error.message.slice(0, 500)
          : 'Не удалось сохранить новую привязку аппаратного токена';
      await this.requests.update(
        { id, status: 'CERTIFICATE_ISSUED' },
        {
          status: 'FAILED',
          failureCode: 'TOKEN_BINDING_COMMIT_FAILED',
          failureMessage,
          proofChallengeHash: null,
          proofExpiresAt: null,
          enrollmentSecretHash: null,
          enrollmentSecretExpiresAt: null,
          enrollmentSecretConsumedAt: new Date(),
          completedAt: new Date(),
        },
      );
      throw error;
    }
    return this.toSummary(saved);
  }

  async changeTokenStatus(
    tokenId: string,
    action: 'suspend' | 'restore' | 'revoke',
    context: AdministrationContext,
  ): Promise<HardwareToken> {
    const token = await this.tokens.findOneBy({ id: tokenId });
    if (!token) throw new NotFoundException('Аппаратный токен не найден');
    if (
      token.ownerUsername.trim().toLowerCase() ===
      context.actor.username.trim().toLowerCase()
    ) {
      throw new ConflictException(
        'Администратор не может изменять состояние собственного аппаратного токена',
      );
    }
    if (action === 'restore' && token.status !== 'SUSPENDED') {
      throw new ConflictException(
        'Восстановить можно только приостановленный токен',
      );
    }
    if (
      action !== 'restore' &&
      !['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED'].includes(token.status)
    ) {
      throw new ConflictException(
        'У аппаратного токена уже нет действующей привязки',
      );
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
      if (action === 'suspend') token.lastSuspendedAt = token.suspendedAt;
      if (action === 'restore') token.lastRestoredAt = new Date();
      token.revokedAt = action === 'revoke' ? new Date() : token.revokedAt;
      const saved = await manager.getRepository(HardwareToken).save(token);
      if (action === 'revoke') {
        await manager.query(
          `UPDATE token_enrollment_requests
              SET status = 'CANCELLED',
                  completed_at = now(),
                  failure_code = $2,
                  failure_message = $3
            WHERE token_id = $1
              AND status = 'FIRST_USE_PENDING'`,
          [
            token.id,
            'TOKEN_REVOKED',
            'Аппаратный токен отозван до первого входа владельца',
          ],
        );
      }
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
          message: undefined,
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
      .leftJoinAndSelect('request.token', 'token')
      .addSelect([
        'request.csrPem',
        'request.certificatePem',
        'request.certificateChainPem',
        'request.proofChallengeHash',
        'request.enrollmentSecretHash',
        'request.enrollmentRunSecretHash',
      ])
      .where('request.id = :id', { id })
      .getOne();
    if (!row)
      throw new NotFoundException('Заявка регистрации токена не найдена');
    return row;
  }

  private async requireEnrollmentTicket(
    row: TokenEnrollmentRequest | undefined,
    enrollmentSecret: string,
    expected: TokenEnrollmentStatus,
  ): Promise<void> {
    if (!row) {
      throw new UnauthorizedException(
        'Одноразовый билет службы регистрации аппаратных токенов недействителен',
      );
    }
    if (row.status !== expected) {
      throw new ConflictException(
        `Операция недоступна в состоянии ${row.status}`,
      );
    }
    if (
      !row.activationExpiresAt ||
      row.activationExpiresAt.getTime() <= Date.now()
    ) {
      throw new UnauthorizedException(
        'Срок активации аппаратного токена истёк',
      );
    }
    if (
      !row.enrollmentSecretHash ||
      !row.enrollmentSecretExpiresAt ||
      row.enrollmentSecretExpiresAt.getTime() <= Date.now() ||
      row.enrollmentSecretConsumedAt
    ) {
      throw new UnauthorizedException(
        'Одноразовый билет службы регистрации аппаратных токенов истёк или уже использован',
      );
    }
    if (row.enrollmentSecretAttempts >= 5) {
      throw new UnauthorizedException(
        'Одноразовый билет службы регистрации аппаратных токенов заблокирован',
      );
    }
    if (
      !this.safeEqual(
        this.hashSecret(enrollmentSecret),
        row.enrollmentSecretHash,
      )
    ) {
      try {
        await this.requests.increment(
          { id: row.id },
          'enrollmentSecretAttempts',
          1,
        );
      } catch (error: unknown) {
        if (
          !error ||
          typeof error !== 'object' ||
          !('code' in error) ||
          error.code !== '23514'
        ) {
          throw error;
        }
      }
      throw new UnauthorizedException(
        'Одноразовый билет службы регистрации аппаратных токенов недействителен',
      );
    }
  }

  private requireEnrollmentRun(
    row: TokenEnrollmentRequest,
    executionSecret: string,
  ): void {
    if (
      !['READY_FOR_ENROLLMENT', 'CSR_RECEIVED', 'CERTIFICATE_ISSUED'].includes(
        row.status,
      )
    ) {
      throw new ConflictException(
        `Операция недоступна в состоянии ${row.status}`,
      );
    }
    if (
      !row.activationExpiresAt ||
      row.activationExpiresAt.getTime() <= Date.now()
    ) {
      throw new UnauthorizedException(
        'Срок активации аппаратного токена истёк',
      );
    }
    if (
      !row.enrollmentRunSecretHash ||
      !row.enrollmentRunExpiresAt ||
      row.enrollmentRunExpiresAt.getTime() <= Date.now() ||
      !this.safeEqual(
        this.hashSecret(executionSecret),
        row.enrollmentRunSecretHash,
      )
    ) {
      throw new UnauthorizedException(
        'Временный ключ запуска скрипта недействителен или истёк',
      );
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
    const activationExpired = await this.requests.find({
      where: {
        status: In([
          'APPROVED',
          'READY_FOR_ENROLLMENT',
          'CSR_RECEIVED',
          'CERTIFICATE_ISSUED',
          'FIRST_USE_PENDING',
        ]),
        activationExpiresAt: LessThanOrEqual(now),
      },
    });
    for (const candidate of activationExpired) {
      await this.dataSource.transaction(async (manager) => {
        const repository = manager.getRepository(TokenEnrollmentRequest);
        const row = await repository
          .createQueryBuilder('request')
          .leftJoinAndSelect('request.token', 'token')
          .where('request.id = :id', { id: candidate.id })
          .setLock('pessimistic_write', undefined, ['request'])
          .getOne();
        if (
          !row?.activationExpiresAt ||
          row.activationExpiresAt.getTime() > Date.now() ||
          ![
            'APPROVED',
            'READY_FOR_ENROLLMENT',
            'CSR_RECEIVED',
            'CERTIFICATE_ISSUED',
            'FIRST_USE_PENDING',
          ].includes(row.status)
        ) {
          return;
        }
        if (row.token?.status === 'FIRST_USE_PENDING') {
          row.token.status = 'REVOKED';
          row.token.revokedAt = now;
          await manager.getRepository(HardwareToken).save(row.token);
        }
        row.status = 'EXPIRED';
        row.completedAt = now;
        row.failureCode = 'FIRST_USE_TIMEOUT';
        row.failureMessage =
          'Токен не был активирован первым входом в течение десяти минут после подтверждения владения ключом';
        row.enrollmentSecretHash = null;
        row.enrollmentSecretExpiresAt = null;
        row.enrollmentSecretConsumedAt = now;
        row.enrollmentRunSecretHash = null;
        row.enrollmentRunExpiresAt = null;
        row.proofChallengeHash = null;
        row.proofExpiresAt = null;
        await repository.save(row);
        await this.auditService.record(
          {
            correlationId: row.id,
            eventTypeCode: 'TOKEN_ENROLLMENT_ACTIVATION_EXPIRED',
            resultCode: 'DENY',
            severityCode: 'WARN',
            actionCode: 'enroll_hardware_token',
            objectTypeCode: 'HARDWARE_TOKEN',
            actorUsername: 'system',
            objectName: row.username,
            message: row.failureMessage,
          },
          manager,
        );
      });
    }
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
      activationExpiresAt: row.activationExpiresAt?.toISOString() ?? null,
      decisionComment: row.decisionComment,
      enrollmentTicketExpiresAt:
        row.status === 'READY_FOR_ENROLLMENT'
          ? (row.enrollmentSecretExpiresAt?.toISOString() ?? null)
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

  private async activateEnrollmentTicket(
    row: TokenEnrollmentRequest,
    context: AdministrationContext,
    manager = this.dataSource.manager,
  ): Promise<EnrollmentTicketResult> {
    const enrollmentSecret = randomBytes(32).toString('base64url');
    row.enrollmentSecretHash = this.hashSecret(enrollmentSecret);
    row.enrollmentSecretExpiresAt = new Date(Date.now() + 10 * 60 * 1000);
    row.enrollmentSecretAttempts = 0;
    row.enrollmentSecretConsumedAt = null;
    row.enrollmentRunSecretHash = null;
    row.enrollmentRunExpiresAt = null;
    row.enrollmentRunClaimedAt = null;
    row.completedAt = null;
    row.failureCode = null;
    row.failureMessage = null;
    row.manufacturer = null;
    row.model = null;
    row.deviceSerial = null;
    row.providerName = null;
    row.containerId = null;
    row.assuranceLevel = null;
    row.csrPem = null;
    row.publicKeyFingerprint = null;
    row.certificatePem = null;
    row.certificateChainPem = null;
    row.certificateSerial = null;
    row.certificateFingerprint = null;
    row.certificateNotAfter = null;
    row.proofChallengeHash = null;
    row.proofExpiresAt = null;
    row.status = 'READY_FOR_ENROLLMENT';
    const saved = await manager.getRepository(TokenEnrollmentRequest).save(row);
    await this.auditService.record(
      {
        correlationId: row.id,
        eventTypeCode: 'TOKEN_ENROLLMENT_TICKET_ISSUED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'enroll_hardware_token',
        objectTypeCode: 'TOKEN_ENROLLMENT',
        actorUsername: context.actor.username,
        actorRole: context.actor.role,
        actorGroups: context.actor.groups,
        objectName: row.username,
        ipAddress: context.ipAddress,
        message:
          'Выпущен одноразовый билет службы регистрации аппаратных токенов на 10 минут',
      },
      manager,
    );
    return {
      enrollment: this.toSummary(saved),
      enrollmentSecret,
      expiresAt: row.enrollmentSecretExpiresAt.toISOString(),
      agentApiUrl:
        process.env.ENROLLMENT_AGENT_PUBLIC_URL ?? 'https://localhost:3543',
    };
  }

  private async assertHardwareAuthenticationCanBeAssigned(
    username: string,
  ): Promise<void> {
    if (await this.demoCertificates.hasBoundCertificateForUser(username)) {
      throw new ConflictException(
        'Для пользователя уже действует программный сертификат; перед активацией аппаратного токена его необходимо отозвать',
      );
    }
  }

  private hashSecret(value: string): string {
    return createHash('sha256').update(value, 'utf8').digest('base64url');
  }

  private verifyTokenProof(
    certificate: X509Certificate,
    challenge: Buffer,
    signature: Buffer,
  ): boolean {
    return verifySignature(
      'sha256',
      challenge,
      certificate.publicKey,
      signature,
    );
  }

  private safeEqual(left: string, right: string): boolean {
    const leftBuffer = Buffer.from(left, 'utf8');
    const rightBuffer = Buffer.from(right, 'utf8');
    return (
      leftBuffer.length === rightBuffer.length &&
      timingSafeEqual(leftBuffer, rightBuffer)
    );
  }
}
