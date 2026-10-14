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
  CreateTestTokenRebindDto,
  CreateTokenEnrollmentDto,
  SubmitTokenCsrDto,
} from './dto/token-enrollment.dto';
import {
  HardwareTokenBindingSnapshot,
  TokenEnrollmentRequest,
  TokenEnrollmentStatus,
} from './token-enrollment.entity';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
  certificateSerial?: string;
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
  testRebindSourceTokenId: string | null;
  testRebindSourceOwner: string | null;
  testRebindSourceCertificateSerial: string | null;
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

export interface TestTokenRebindConfiguration {
  enabled: boolean;
  configuredAdministratorTokens: Array<{
    ownerUsername: string;
    certificateSerial: string;
  }>;
}

@Injectable()
export class TokenEnrollmentService {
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

  async listRequests(
    status?: TokenEnrollmentStatus,
  ): Promise<TokenEnrollmentSummary[]> {
    await this.expireRequests();
    const query = this.requests
      .createQueryBuilder('request')
      .leftJoinAndSelect(
        'request.testRebindSourceToken',
        'testRebindSourceToken',
      )
      .orderBy('request.requested_at', 'DESC')
      .take(250);
    if (status) query.andWhere('request.status = :status', { status });
    const rows = await query.getMany();
    return rows.map((row) => this.toSummary(row));
  }

  async listTokens(): Promise<HardwareToken[]> {
    return this.tokens.find({ order: { createdAt: 'DESC' } });
  }

  async getTestRebindConfiguration(): Promise<TestTokenRebindConfiguration> {
    if (!this.isTestRebindEnabled()) {
      return { enabled: false, configuredAdministratorTokens: [] };
    }

    const registeredSerials = new Set(
      (await this.tokens.find({ select: { certificateSerial: true } })).map(
        (token) => token.certificateSerial,
      ),
    );
    const ownerUsername =
      process.env.ADMIN_HARDWARE_USERNAME?.trim().toLowerCase() || 'admin1';
    const configuredAdministratorTokens = this.configuredAdminSerials()
      .filter((certificateSerial) => !registeredSerials.has(certificateSerial))
      .map((certificateSerial) => ({ ownerUsername, certificateSerial }));

    return { enabled: true, configuredAdministratorTokens };
  }

  async createTestRebind(
    input: CreateTestTokenRebindDto,
    context: AdministrationContext,
  ): Promise<EnrollmentTicketResult> {
    this.requireTestRebindEnabled();
    const username = input.username.trim().toLowerCase();
    await this.ldapService.findIdentity(username);
    await this.expireRequests();

    if (!!input.sourceTokenId === !!input.sourceConfiguredCertificateSerial) {
      throw new BadRequestException(
        'Нужно выбрать ровно одну исходную привязку токена',
      );
    }

    let sourceToken: HardwareToken | null = null;
    let sourceOwner: string;
    let sourceCertificateSerial: string;
    let sourceDeviceSerial: string;

    if (input.sourceTokenId) {
      sourceToken = await this.tokens.findOneBy({ id: input.sourceTokenId });
      if (!sourceToken) {
        throw new NotFoundException('Исходный аппаратный токен не найден');
      }
      const sameOwnerPendingRenewal =
        sourceToken.status === 'FIRST_USE_PENDING' &&
        sourceToken.ownerUsername === username;
      if (sourceToken.status !== 'ACTIVE' && !sameOwnerPendingRenewal) {
        throw new ConflictException(
          'Передать другому владельцу можно только активный токен',
        );
      }
      if (!sourceToken.deviceSerial) {
        throw new ConflictException(
          'Для исходного токена отсутствует серийный номер устройства',
        );
      }
      sourceOwner = sourceToken.ownerUsername;
      sourceCertificateSerial = sourceToken.certificateSerial;
      sourceDeviceSerial = sourceToken.deviceSerial;
    } else {
      sourceCertificateSerial = normalizeCertificateSerialNumber(
        input.sourceConfiguredCertificateSerial!,
      );
      if (!this.configuredAdminSerials().includes(sourceCertificateSerial)) {
        throw new ForbiddenException(
          'Сертификат не входит в разрешённый список аппаратных сертификатов администратора',
        );
      }
      if (!input.sourceDeviceSerial) {
        throw new BadRequestException(
          'Для исходного токена admin1 требуется серийный номер устройства',
        );
      }
      sourceOwner =
        process.env.ADMIN_HARDWARE_USERNAME?.trim().toLowerCase() || 'admin1';
      sourceDeviceSerial = input.sourceDeviceSerial.trim();
    }

    const existingSourceOwners = await this.ldapService.findExistingUsernames([
      sourceOwner,
    ]);
    if (!existingSourceOwners.has(sourceOwner)) {
      throw new ConflictException(
        'Нельзя перепривязать токен: его текущий владелец отсутствует в OpenLDAP',
      );
    }

    const sameOwnerRenewal = sourceOwner === username;
    if (!sameOwnerRenewal && (await this.hardwareBindingExists(username))) {
      throw new ConflictException(
        'У нового владельца уже есть активная аппаратная привязка',
      );
    }
    const openForTarget = sameOwnerRenewal
      ? false
      : await this.requests.exists({
          where: {
            username,
            status: In(this.openEnrollmentStatuses()),
          },
        });
    if (openForTarget) {
      throw new ConflictException(
        'Для нового владельца уже существует незавершённая регистрация токена',
      );
    }
    const openForSource = await this.requests.exists({
      where: {
        testRebindSourceCertificateSerial: sourceCertificateSerial,
        status: In(this.openEnrollmentStatuses()),
      },
    });
    if (openForSource) {
      throw new ConflictException(
        'Для исходного токена уже выполняется тестовая перепривязка',
      );
    }

    const row = await this.requests.save({
      username,
      operation: 'REPLACE',
      status: 'APPROVED',
      requestedBy: context.actor.username,
      expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
      requestedValidityDays: input.validityDays ?? 365,
      decidedBy: 'test-rebind-mode',
      decidedAt: new Date(),
      decisionComment: sameOwnerRenewal
        ? 'Изолированное тестовое перевыпускание аппаратного сертификата'
        : 'Изолированная тестовая перепривязка',
      enrollmentSecretHash: null,
      enrollmentSecretExpiresAt: null,
      enrollmentSecretAttempts: 0,
      enrollmentSecretConsumedAt: null,
      testRebindSourceToken: sourceToken,
      testRebindSourceOwner: sourceOwner,
      testRebindSourceCertificateSerial: sourceCertificateSerial,
      testRebindSourceDeviceSerial: sourceDeviceSerial,
      completedAt: null,
      failureCode: null,
      failureMessage: null,
    });
    await this.auditService.record({
      correlationId: row.id,
      eventTypeCode: 'TOKEN_ENROLLMENT_REQUESTED',
      resultCode: 'SUCCESS',
      severityCode: 'WARN',
      actionCode: 'enroll_hardware_token',
      objectTypeCode: 'TOKEN_ENROLLMENT',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: username,
      ipAddress: context.ipAddress,
      message: sameOwnerRenewal
        ? `Создано тестовое перевыпускание аппаратного сертификата ${username}`
        : `Создана тестовая перепривязка токена ${sourceOwner} -> ${username}`,
    });
    return {
      ...(await this.activateEnrollmentTicket(row, context)),
      deviceSerial: sourceDeviceSerial,
    };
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
  ): Promise<EnrollmentTicketResult> {
    const row = await this.loadSensitiveRequest(id);
    if (!row)
      throw new NotFoundException('Заявка регистрации токена не найдена');
    if (!['APPROVED', 'FAILED'].includes(row.status)) {
      throw new ConflictException(
        'Одноразовый билет можно выпустить только после согласования',
      );
    }
    if (
      row.requestedBy.toLowerCase() !== context.actor.username.toLowerCase()
    ) {
      throw new ForbiddenException(
        'Выпустить билет может только создавший заявку администратор',
      );
    }
    return this.activateEnrollmentTicket(row, context);
  }

  async claimEnrollmentRun(
    id: string,
    enrollmentSecret: string,
    ipAddress?: string,
  ): Promise<EnrollmentRunResult> {
    const executionSecret = randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000);
    let saved: TokenEnrollmentRequest;

    await this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(TokenEnrollmentRequest);
      const row = await repository
        .createQueryBuilder('request')
        .leftJoinAndSelect('request.token', 'token')
        .leftJoinAndSelect(
          'request.testRebindSourceToken',
          'testRebindSourceToken',
        )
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
      !['PENDING_APPROVAL', 'APPROVED', 'READY_FOR_ENROLLMENT'].includes(
        row.status,
      )
    ) {
      throw new ConflictException('Эту заявку уже нельзя безопасно отменить');
    }
    row.status = 'CANCELLED';
    row.enrollmentSecretHash = null;
    row.enrollmentSecretExpiresAt = null;
    row.enrollmentSecretConsumedAt = new Date();
    row.enrollmentRunSecretHash = null;
    row.enrollmentRunExpiresAt = null;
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
    const row = await this.loadSensitiveRequest(id);
    this.requireEnrollmentRun(row, enrollmentSecret);
    const testRebind = Boolean(row.testRebindSourceCertificateSerial);
    if (testRebind) this.requireTestRebindEnabled();
    else await this.assertHardwareAuthenticationCanBeAssigned(row.username);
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
      const occupied = await this.tokens.findOne({
        where: {
          manufacturer: input.manufacturer.trim(),
          deviceSerial,
        },
      });
      if (testRebind) {
        if (deviceSerial !== row.testRebindSourceDeviceSerial) {
          throw new ConflictException(
            'Служба регистрации аппаратных токенов подключена не к тому физическому токену, который выбран для тестовой перепривязки',
          );
        }
        if (
          row.testRebindSourceToken &&
          (!occupied || occupied.id !== row.testRebindSourceToken.id)
        ) {
          throw new ConflictException(
            'Активная привязка исходного токена изменилась после подготовки теста',
          );
        }
        if (!row.testRebindSourceToken && occupied) {
          throw new ConflictException(
            'Физический токен уже зарегистрирован в общем реестре; обновите список и выберите найденную привязку',
          );
        }
      } else if (occupied && row.operation === 'NEW') {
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
    const row = await this.loadSensitiveRequest(id);
    this.requireEnrollmentRun(row, enrollmentSecret);
    const testRebind = Boolean(row.testRebindSourceCertificateSerial);
    if (testRebind) this.requireTestRebindEnabled();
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

    const replacedTokens = testRebind
      ? []
      : row.operation === 'NEW'
        ? []
        : await this.tokens.find({
            where: {
              ownerUsername: row.username,
              status: In(['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED']),
            },
          });
    const ownersToClose = new Set<string>();
    if (replacedTokens.length > 0) ownersToClose.add(row.username);
    if (testRebind) {
      ownersToClose.add(row.username);
      ownersToClose.add(row.testRebindSourceOwner!);
    }
    for (const owner of ownersToClose) {
      await this.accessSessions.closeUserSessions(owner);
    }

    let saved: TokenEnrollmentRequest;
    try {
      saved = await this.dataSource.transaction(async (manager) => {
        const requestRepository = manager.getRepository(TokenEnrollmentRequest);
        const lockedRow = await requestRepository
          .createQueryBuilder('request')
          .leftJoinAndSelect(
            'request.testRebindSourceToken',
            'testRebindSourceToken',
          )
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
        if (lockedRow.testRebindSourceCertificateSerial) {
          const activeTargetBinding = await tokenRepository
            .createQueryBuilder('token')
            .where('token.owner_username = :username', {
              username: lockedRow.username,
            })
            .andWhere('token.status IN (:...statuses)', {
              statuses: ['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED'],
            })
            .andWhere(
              lockedRow.testRebindSourceToken
                ? 'token.id <> :sourceTokenId'
                : '1 = 1',
              lockedRow.testRebindSourceToken
                ? { sourceTokenId: lockedRow.testRebindSourceToken.id }
                : {},
            )
            .setLock('pessimistic_write')
            .getOne();
          if (activeTargetBinding) {
            throw new ConflictException(
              'У нового владельца появилась другая активная аппаратная привязка',
            );
          }

          let sourceToken: HardwareToken;
          if (lockedRow.testRebindSourceToken) {
            const lockedSource = await tokenRepository
              .createQueryBuilder('token')
              .addSelect([
                'token.certificatePem',
                'token.certificateChainPem',
              ])
              .where('token.id = :id', {
                id: lockedRow.testRebindSourceToken.id,
              })
              .setLock('pessimistic_write')
              .getOne();
            if (
              !lockedSource ||
              !(
                lockedSource.status === 'ACTIVE' ||
                (lockedSource.status === 'FIRST_USE_PENDING' &&
                  lockedRow.testRebindSourceOwner === lockedRow.username)
              ) ||
              lockedSource.ownerUsername !== lockedRow.testRebindSourceOwner ||
              lockedSource.certificateSerial !==
                lockedRow.testRebindSourceCertificateSerial ||
              lockedSource.deviceSerial !==
                lockedRow.testRebindSourceDeviceSerial
            ) {
              throw new ConflictException(
                'Исходная привязка токена изменилась после подготовки теста',
              );
            }
            sourceToken = lockedSource;
          } else {
            const existingSource = await tokenRepository.findOneBy({
              certificateSerial: lockedRow.testRebindSourceCertificateSerial,
            });
            if (existingSource) {
              throw new ConflictException(
                'Исходный сертификат уже появился в общем реестре токенов',
              );
            }
            const legacyFingerprint = createHash('sha256')
              .update(
                `legacy-admin:${lockedRow.testRebindSourceCertificateSerial}`,
              )
              .digest('base64url');
            sourceToken = await tokenRepository.save({
              ownerUsername: lockedRow.testRebindSourceOwner!,
              manufacturer: lockedRow.manufacturer!,
              model: lockedRow.model!,
              deviceSerial: lockedRow.testRebindSourceDeviceSerial,
              providerName: lockedRow.providerName!,
              containerId: `legacy-admin:${lockedRow.testRebindSourceCertificateSerial}`,
              publicKeyFingerprint: legacyFingerprint,
              certificateSerial: lockedRow.testRebindSourceCertificateSerial,
              certificateFingerprint: createHash('sha256')
                .update(
                  `legacy-certificate:${lockedRow.testRebindSourceCertificateSerial}`,
                )
                .digest('hex')
                .toUpperCase(),
              certificateNotAfter: new Date('9999-12-31T23:59:59.000Z'),
              certificatePem: '',
              certificateChainPem: '',
              setupChallengeHash: null,
              setupChallengeExpiresAt: null,
              assuranceLevel: 'UNKNOWN',
              status: 'ACTIVE',
              firstUsedAt: new Date(),
              suspendedAt: null,
              lastSuspendedAt: null,
              lastRestoredAt: null,
              revokedAt: null,
            });
            lockedRow.testRebindSourceToken = sourceToken;
          }
          lockedRow.testRebindSourceSnapshot =
            this.snapshotHardwareToken(sourceToken);
          tokenToReuse = sourceToken;
        } else if (lockedRow.operation !== 'NEW') {
          tokenToReuse = await tokenRepository
            .createQueryBuilder('token')
            .where('lower(token.manufacturer) = lower(:manufacturer)', {
              manufacturer: lockedRow.manufacturer,
            })
            .andWhere('token.device_serial = :deviceSerial', {
              deviceSerial: lockedRow.deviceSerial,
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

  async rollbackTestRebind(
    id: string,
    context: AdministrationContext,
  ): Promise<TokenEnrollmentSummary> {
    this.requireTestRebindEnabled();
    const row = await this.loadSensitiveRequest(id);
    if (!row.testRebindSourceCertificateSerial) {
      throw new BadRequestException(
        'Заявка не является тестовой перепривязкой токена',
      );
    }
    if (
      row.requestedBy.toLowerCase() !== context.actor.username.toLowerCase()
    ) {
      throw new ForbiddenException(
        'Откатить тестовую перепривязку может только создавший её администратор',
      );
    }
    if (
      row.status !== 'FIRST_USE_PENDING' ||
      !row.token ||
      !row.testRebindSourceSnapshot
    ) {
      throw new ConflictException(
        'Откат доступен только до первого успешного входа нового владельца',
      );
    }

    await this.accessSessions.closeUserSessions(row.username);
    const saved = await this.dataSource.transaction(async (manager) => {
      const requestRepository = manager.getRepository(TokenEnrollmentRequest);
      const lockedRow = await requestRepository
        .createQueryBuilder('request')
        .leftJoinAndSelect('request.token', 'token')
        .leftJoinAndSelect(
          'request.testRebindSourceToken',
          'testRebindSourceToken',
        )
        .where('request.id = :id', { id })
        // The joined token relations are optional, so only the request row may
        // be named in FOR UPDATE. Both token rows are locked explicitly below.
        .setLock('pessimistic_write', undefined, ['request'])
        .getOne();
      if (
        !lockedRow ||
        lockedRow.status !== 'FIRST_USE_PENDING' ||
        !lockedRow.token ||
        !lockedRow.testRebindSourceToken ||
        !lockedRow.testRebindSourceSnapshot ||
        lockedRow.token.id !== lockedRow.testRebindSourceToken.id
      ) {
        throw new ConflictException(
          'Состояние перепривязки изменилось; откат больше недоступен',
        );
      }

      const tokenRepository = manager.getRepository(HardwareToken);
      const token = await tokenRepository
        .createQueryBuilder('token')
        .where('token.id = :id', { id: lockedRow.token.id })
        .setLock('pessimistic_write')
        .getOne();
      if (!token || token.status !== 'FIRST_USE_PENDING') {
        throw new ConflictException(
          'Токен уже использован или его состояние было изменено',
        );
      }

      const now = new Date();
      this.restoreHardwareTokenSnapshot(
        token,
        lockedRow.testRebindSourceSnapshot,
      );
      await tokenRepository.save(token);

      lockedRow.status = 'CANCELLED';
      lockedRow.completedAt = now;
      lockedRow.failureCode = 'TEST_REBIND_ROLLED_BACK';
      lockedRow.failureMessage =
        'Тестовая перепривязка отменена до первого входа нового владельца';
      const updated = await requestRepository.save(lockedRow);
      await this.auditService.record(
        {
          correlationId: lockedRow.id,
          eventTypeCode: 'TOKEN_ENROLLMENT_CANCELLED',
          resultCode: 'SUCCESS',
          severityCode: 'WARN',
          actionCode: 'manage_hardware_token',
          objectTypeCode: 'HARDWARE_TOKEN',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: lockedRow.testRebindSourceOwner!,
          ipAddress: context.ipAddress,
          message: `Тестовая перепривязка ${lockedRow.testRebindSourceOwner} -> ${lockedRow.username} отменена`,
        },
        manager,
      );
      return updated;
    });
    return this.toSummary(saved);
  }

  private snapshotHardwareToken(
    token: HardwareToken,
  ): HardwareTokenBindingSnapshot {
    return {
      ownerUsername: token.ownerUsername,
      manufacturer: token.manufacturer,
      model: token.model,
      deviceSerial: token.deviceSerial,
      providerName: token.providerName,
      containerId: token.containerId,
      publicKeyFingerprint: token.publicKeyFingerprint,
      certificateSerial: token.certificateSerial,
      certificateFingerprint: token.certificateFingerprint,
      certificateNotAfter: token.certificateNotAfter.toISOString(),
      certificatePem: token.certificatePem ?? '',
      certificateChainPem: token.certificateChainPem ?? '',
      assuranceLevel: token.assuranceLevel,
      status: token.status,
      firstUsedAt: token.firstUsedAt?.toISOString() ?? null,
      suspendedAt: token.suspendedAt?.toISOString() ?? null,
      lastSuspendedAt: token.lastSuspendedAt?.toISOString() ?? null,
      lastRestoredAt: token.lastRestoredAt?.toISOString() ?? null,
      revokedAt: token.revokedAt?.toISOString() ?? null,
    };
  }

  private restoreHardwareTokenSnapshot(
    token: HardwareToken,
    snapshot: HardwareTokenBindingSnapshot,
  ): void {
    token.ownerUsername = snapshot.ownerUsername;
    token.manufacturer = snapshot.manufacturer;
    token.model = snapshot.model;
    token.deviceSerial = snapshot.deviceSerial;
    token.providerName = snapshot.providerName;
    token.containerId = snapshot.containerId;
    token.publicKeyFingerprint = snapshot.publicKeyFingerprint;
    token.certificateSerial = snapshot.certificateSerial;
    token.certificateFingerprint = snapshot.certificateFingerprint;
    token.certificateNotAfter = new Date(snapshot.certificateNotAfter);
    token.certificatePem = snapshot.certificatePem;
    token.certificateChainPem = snapshot.certificateChainPem;
    token.setupChallengeHash = null;
    token.setupChallengeExpiresAt = null;
    token.assuranceLevel = snapshot.assuranceLevel;
    token.status = snapshot.status;
    token.firstUsedAt = snapshot.firstUsedAt
      ? new Date(snapshot.firstUsedAt)
      : null;
    token.suspendedAt = snapshot.suspendedAt
      ? new Date(snapshot.suspendedAt)
      : null;
    token.lastSuspendedAt = snapshot.lastSuspendedAt
      ? new Date(snapshot.lastSuspendedAt)
      : null;
    token.lastRestoredAt = snapshot.lastRestoredAt
      ? new Date(snapshot.lastRestoredAt)
      : null;
    token.revokedAt = snapshot.revokedAt
      ? new Date(snapshot.revokedAt)
      : null;
  }

  private async loadSensitiveRequest(
    id: string,
  ): Promise<TokenEnrollmentRequest> {
    const row = await this.requests
      .createQueryBuilder('request')
      .leftJoinAndSelect('request.token', 'token')
      .leftJoinAndSelect(
        'request.testRebindSourceToken',
        'testRebindSourceToken',
      )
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
    await this.requests
      .createQueryBuilder()
      .update()
      .set({
        status: 'APPROVED',
        enrollmentSecretHash: null,
        enrollmentSecretExpiresAt: null,
        enrollmentSecretConsumedAt: new Date(),
        enrollmentRunSecretHash: null,
        enrollmentRunExpiresAt: null,
      })
      .where('status = :status', { status: 'READY_FOR_ENROLLMENT' })
      .andWhere('enrollment_secret_expires_at <= :now', { now })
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
      testRebindSourceTokenId: row.testRebindSourceToken?.id ?? null,
      testRebindSourceOwner: row.testRebindSourceOwner ?? null,
      testRebindSourceCertificateSerial:
        row.testRebindSourceCertificateSerial ?? null,
    };
  }

  private async activateEnrollmentTicket(
    row: TokenEnrollmentRequest,
    context: AdministrationContext,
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
    const saved = await this.requests.save(row);
    await this.auditService.record({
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
      message: row.testRebindSourceCertificateSerial
        ? 'Выпущен одноразовый билет для тестовой перепривязки токена'
        : 'Выпущен одноразовый билет службы регистрации аппаратных токенов на 10 минут',
    });
    return {
      enrollment: this.toSummary(saved),
      enrollmentSecret,
      expiresAt: row.enrollmentSecretExpiresAt.toISOString(),
      agentApiUrl:
        process.env.ENROLLMENT_AGENT_PUBLIC_URL ??
        process.env.STATION_BOOTSTRAP_PUBLIC_URL ??
        'https://localhost:3443',
    };
  }

  private isTestRebindEnabled(): boolean {
    return (
      process.env.PAM_LOCAL_DEVELOPMENT_MODE?.trim().toLowerCase() === 'true' &&
      process.env.HARDWARE_TOKEN_REBIND_TEST_ENABLED?.trim().toLowerCase() ===
        'true'
    );
  }

  private requireTestRebindEnabled(): void {
    if (!this.isTestRebindEnabled()) {
      throw new NotFoundException(
        'Тестовая перепривязка аппаратных токенов отключена',
      );
    }
  }

  private configuredAdminSerials(): string[] {
    if (
      process.env.ADMIN_HARDWARE_CERTIFICATE_REQUIRED?.trim().toLowerCase() !==
      'true'
    ) {
      return [];
    }
    return (process.env.ADMIN_HARDWARE_CERTIFICATE_SERIALS ?? '')
      .split(',')
      .map((serial) => normalizeCertificateSerialNumber(serial))
      .filter(Boolean);
  }

  private openEnrollmentStatuses(): TokenEnrollmentStatus[] {
    return [
      'PENDING_APPROVAL',
      'APPROVED',
      'READY_FOR_ENROLLMENT',
      'CSR_RECEIVED',
      'CERTIFICATE_ISSUED',
      'FIRST_USE_PENDING',
    ];
  }

  private async hardwareBindingExists(username: string): Promise<boolean> {
    return this.tokens.exists({
      where: {
        ownerUsername: username,
        status: In(['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED']),
      },
    });
  }

  private async assertHardwareAuthenticationCanBeAssigned(
    username: string,
  ): Promise<void> {
    if (await this.demoCertificates.hasBoundCertificateForUser(username)) {
      throw new ConflictException(
        'Для пользователя уже действует программный демонстрационный сертификат; перед активацией аппаратного токена его необходимо отозвать',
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
