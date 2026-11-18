import {
  createHash,
  randomBytes,
  randomUUID,
  timingSafeEqual,
  verify as verifySignature,
  X509Certificate,
} from 'node:crypto';
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';

import {
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { AuditService, type AuditEventTypeCode } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from '../auth/certificate-serial';
import { LdapService, type LdapUserIdentity } from '../ldap/ldap.service';
import { DemoCertificateAdministrationService } from './certificate-administration.service';
import type { CreateSoftwareCertificateEnrollmentDto } from './dto/software-certificate-enrollment.dto';
import {
  SoftwareCertificateEnrollment,
  type SoftwareCertificateKeyPlatform,
  type SoftwareCertificateKeyProtection,
} from './software-certificate-enrollment.entity';
import { TrustedDeviceService } from './trusted-device.service';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

export interface SoftwareCertificateEnrollmentTicket {
  enrollment: SoftwareCertificateEnrollmentSummary;
  enrollmentSecret: string;
  deviceChallenge: string;
  trustedDeviceCertificateSerial: string;
  agentApiUrl: string;
}

export interface SoftwareCertificateKeyDeclaration {
  format: 'PAM_TPM_DECLARATION_V1';
  platform: SoftwareCertificateKeyPlatform;
  provider: string;
  hardwareBacked: true;
  exportable: false;
  keyReference: string;
}

export interface SoftwareCertificateEnrollmentSummary {
  id: string;
  username: string;
  trustedDeviceId: string;
  trustedDeviceName: string;
  trustedDevicePlatform: SoftwareCertificateKeyPlatform;
  status: string;
  requestedBy: string;
  requestedAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
  expiresAt: string;
  certificateSerial: string | null;
  certificateNotAfter: string | null;
  keyProtection: SoftwareCertificateKeyProtection | null;
  keyAttestationLevel: 'TPM_DECLARED' | 'TPM_ATTESTED' | null;
  failureMessage: string | null;
}

@Injectable()
export class SoftwareCertificateEnrollmentService {
  constructor(
    @InjectRepository(SoftwareCertificateEnrollment)
    private readonly enrollments: Repository<SoftwareCertificateEnrollment>,
    private readonly ldapService: LdapService,
    private readonly trustedDevices: TrustedDeviceService,
    private readonly certificates: DemoCertificateAdministrationService,
    private readonly auditService: AuditService,
  ) {}

  async list(): Promise<SoftwareCertificateEnrollmentSummary[]> {
    await this.expireStaleEnrollments();
    return (
      await this.enrollments.find({ order: { requestedAt: 'DESC' }, take: 100 })
    ).map((row) => this.toSummary(row));
  }

  async request(
    input: CreateSoftwareCertificateEnrollmentDto,
    context: AdministrationContext,
  ): Promise<SoftwareCertificateEnrollmentSummary> {
    const username = input.username.trim().toLowerCase();
    await this.ldapService.findIdentity(username);
    await this.certificates.assertIssuanceAllowed(username);
    const devices = await this.trustedDevices.list();
    const device = devices.find((item) => item.id === input.trustedDeviceId);
    if (!device)
      throw new NotFoundException('Доверенное устройство не найдено');
    if (
      device.status !== 'ACTIVE' ||
      !['WINDOWS', 'LINUX'].includes(device.platform) ||
      !['TPM_DECLARED', 'TPM_ATTESTED'].includes(device.assuranceLevel)
    ) {
      throw new ConflictException(
        'Для автоматической установки выберите активное доверенное Windows- или Linux-устройство с TPM',
      );
    }
    await this.expireStaleEnrollments(username);
    if (
      await this.enrollments.exists({
        where: [
          { username, status: 'READY' },
          { username, status: 'PENDING_APPROVAL' },
          { username, status: 'APPROVED' },
          { username, status: 'CLAIMED' },
          { username, status: 'CERTIFICATE_ISSUED' },
        ],
      })
    ) {
      throw new ConflictException(
        'Для пользователя уже подготовлен незавершённый файл автоматической установки',
      );
    }

    const reservedSecret = randomBytes(32).toString('base64url');
    const reservedChallenge = randomBytes(32);
    const row = this.enrollments.create({
      username,
      trustedDevice: { id: input.trustedDeviceId } as never,
      status: 'PENDING_APPROVAL',
      requestedBy: context.actor.username,
      decidedBy: null,
      decidedAt: null,
      decisionComment: null,
      expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
      validityDays: input.validityDays,
      enrollmentSecretHash: this.hash(reservedSecret),
      enrollmentSecretConsumedAt: null,
      runSecretHash: null,
      claimedAt: null,
      claimedIp: null,
      deviceChallengeHash: this.hashBytes(reservedChallenge),
      csrPem: null,
      certificatePem: null,
      certificateChainPem: null,
      certificateSerial: null,
      certificateFingerprint: null,
      certificateNotAfter: null,
      keyPlatform: null,
      keyProvider: null,
      keyProtection: null,
      keyAttestationLevel: null,
      proofChallengeHash: null,
      proofExpiresAt: null,
      completedAt: null,
      failureMessage: null,
    });
    const saved = await this.enrollments.save(row);
    saved.trustedDevice = {
      id: device.id,
      name: device.name,
      platform: device.platform,
    } as never;
    await this.auditService.record({
      correlationId: saved.id,
      eventTypeCode: 'SOFTWARE_CERTIFICATE_ENROLLMENT_CREATED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'issue_certificate',
      objectTypeCode: 'CLIENT_CERTIFICATE',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: username,
      ipAddress: context.ipAddress,
      message: `Создана заявка на выпуск программного сертификата на устройство ${device.name}`,
    });
    return this.toSummary(saved);
  }

  async decide(
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    comment: string | undefined,
    context: AdministrationContext,
  ): Promise<SoftwareCertificateEnrollmentSummary> {
    await this.expireStaleEnrollments(undefined, id);
    const row = await this.enrollments.findOneBy({ id });
    if (!row) {
      throw new NotFoundException(
        'Заявка на выпуск программного сертификата не найдена',
      );
    }
    if (row.status !== 'PENDING_APPROVAL') {
      throw new ConflictException('Заявка уже обработана');
    }
    if (
      row.requestedBy.trim().toLowerCase() ===
      context.actor.username.trim().toLowerCase()
    ) {
      throw new ConflictException('Нельзя согласовать собственную заявку');
    }
    if (decision === 'REJECTED' && !comment?.trim()) {
      throw new ConflictException('При отклонении укажите причину');
    }
    if (decision === 'APPROVED') {
      await this.ldapService.findIdentity(row.username);
      await this.certificates.assertIssuanceAllowed(row.username);
    }
    const decidedAt = new Date();
    const update = await this.enrollments.update(
      { id, status: 'PENDING_APPROVAL' },
      {
        status: decision,
        decidedBy: context.actor.username,
        decidedAt,
        decisionComment: comment?.trim() || null,
        completedAt: decision === 'REJECTED' ? decidedAt : null,
      },
    );
    if (update.affected !== 1) {
      throw new ConflictException('Заявка уже обработана');
    }
    row.status = decision;
    row.decidedBy = context.actor.username;
    row.decidedAt = decidedAt;
    row.decisionComment = comment?.trim() || null;
    row.completedAt = decision === 'REJECTED' ? decidedAt : null;
    await this.auditService.record({
      correlationId: row.id,
      eventTypeCode:
        decision === 'APPROVED'
          ? 'SOFTWARE_CERTIFICATE_ENROLLMENT_APPROVED'
          : 'SOFTWARE_CERTIFICATE_ENROLLMENT_REJECTED',
      resultCode: decision === 'APPROVED' ? 'ALLOW' : 'DENY',
      severityCode: decision === 'APPROVED' ? 'INFO' : 'WARN',
      actionCode: 'issue_certificate',
      objectTypeCode: 'CLIENT_CERTIFICATE',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: row.username,
      ipAddress: context.ipAddress,
      message:
        decision === 'APPROVED'
          ? 'Выпуск программного сертификата согласован'
          : `Выпуск программного сертификата отклонён: ${row.decisionComment}`,
    });
    return this.toSummary(row);
  }

  async cancel(
    id: string,
    context: AdministrationContext,
  ): Promise<SoftwareCertificateEnrollmentSummary> {
    await this.expireStaleEnrollments(undefined, id);
    const row = await this.enrollments
      .createQueryBuilder('enrollment')
      .leftJoinAndSelect('enrollment.trustedDevice', 'trustedDevice')
      .addSelect([
        'enrollment.enrollmentSecretHash',
        'enrollment.runSecretHash',
        'enrollment.proofChallengeHash',
      ])
      .where('enrollment.id = :id', { id })
      .getOne();
    if (!row) {
      throw new NotFoundException(
        'Заявка на выпуск программного сертификата не найдена',
      );
    }
    if (
      row.requestedBy.trim().toLowerCase() !==
      context.actor.username.trim().toLowerCase()
    ) {
      throw new ForbiddenException(
        'Отменить заявку может только создавший её администратор',
      );
    }
    if (!['PENDING_APPROVAL', 'APPROVED', 'READY'].includes(row.status)) {
      throw new ConflictException('Эту заявку уже нельзя безопасно отменить');
    }

    row.status = 'CANCELLED';
    row.decisionComment = 'Отменена инициатором';
    row.enrollmentSecretHash = this.hash(randomBytes(32).toString('base64url'));
    row.enrollmentSecretConsumedAt = new Date();
    row.runSecretHash = null;
    row.proofChallengeHash = null;
    row.proofExpiresAt = null;
    row.completedAt = new Date();
    row.failureMessage = null;
    const saved = await this.enrollments.save(row);

    await this.auditService.record({
      correlationId: row.id,
      eventTypeCode: 'SOFTWARE_CERTIFICATE_ENROLLMENT_CANCELLED',
      resultCode: 'SUCCESS',
      severityCode: 'WARN',
      actionCode: 'issue_certificate',
      objectTypeCode: 'CLIENT_CERTIFICATE',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: row.username,
      ipAddress: context.ipAddress,
      message: `Заявка на выпуск сертификата для рабочего места ${row.trustedDevice.name} отменена инициатором`,
    });
    return this.toSummary(saved);
  }

  async issueApproved(
    id: string,
    context: AdministrationContext,
  ): Promise<SoftwareCertificateEnrollmentTicket> {
    const row = await this.loadSensitive(id);
    this.requireStatus(row, 'APPROVED');
    if (
      row.requestedBy.trim().toLowerCase() !==
      context.actor.username.trim().toLowerCase()
    ) {
      throw new ForbiddenException(
        'Скачать установщик может только администратор, создавший заявку',
      );
    }
    await this.ldapService.findIdentity(row.username);
    await this.certificates.assertIssuanceAllowed(row.username);
    const devices = await this.trustedDevices.list();
    const device = devices.find((item) => item.id === row.trustedDevice.id);
    if (
      !device ||
      device.status !== 'ACTIVE' ||
      !['WINDOWS', 'LINUX'].includes(device.platform) ||
      !['TPM_DECLARED', 'TPM_ATTESTED'].includes(device.assuranceLevel)
    ) {
      throw new ConflictException(
        'Выбранное доверенное рабочее место больше не подходит для выпуска сертификата',
      );
    }
    const enrollmentSecret = randomBytes(32).toString('base64url');
    const deviceChallenge = randomBytes(32);
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000);
    const update = await this.enrollments.update(
      { id, status: 'APPROVED' },
      {
        status: 'READY',
        expiresAt,
        enrollmentSecretHash: this.hash(enrollmentSecret),
        enrollmentSecretConsumedAt: null,
        runSecretHash: null,
        deviceChallengeHash: this.hashBytes(deviceChallenge),
        claimedAt: null,
        claimedIp: null,
        completedAt: null,
        failureMessage: null,
      },
    );
    if (update.affected !== 1) {
      throw new ConflictException(
        'Одноразовый установщик уже был выдан или заявка изменила состояние',
      );
    }
    row.status = 'READY';
    row.expiresAt = expiresAt;
    row.enrollmentSecretHash = this.hash(enrollmentSecret);
    row.enrollmentSecretConsumedAt = null;
    row.runSecretHash = null;
    row.deviceChallengeHash = this.hashBytes(deviceChallenge);
    row.claimedAt = null;
    row.claimedIp = null;
    row.completedAt = null;
    row.failureMessage = null;
    const saved = row;
    saved.trustedDevice = {
      id: device.id,
      name: device.name,
      platform: device.platform,
    } as never;
    await this.auditService.record({
      correlationId: saved.id,
      eventTypeCode: 'SOFTWARE_CERTIFICATE_INSTALLER_ISSUED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'issue_certificate',
      objectTypeCode: 'CLIENT_CERTIFICATE',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: saved.username,
      ipAddress: context.ipAddress,
      message: `Выдан одноразовый установщик для устройства ${device.name}`,
    });
    return {
      enrollment: this.toSummary(saved),
      enrollmentSecret,
      deviceChallenge: deviceChallenge.toString('base64'),
      trustedDeviceCertificateSerial: device.certificateSerial,
      agentApiUrl: this.agentUrl(),
    };
  }

  async claim(
    id: string,
    enrollmentSecret: string,
    proof: { challenge: string; signature: string },
    ipAddress?: string,
  ): Promise<{ runSecret: string; username: string }> {
    const row = await this.loadSensitive(id);
    this.requireStatus(row, 'READY');
    this.requireNotExpired(row);
    this.requireSecret(enrollmentSecret, row.enrollmentSecretHash);
    const challenge = Buffer.from(proof.challenge, 'base64');
    if (this.hashBytes(challenge) !== row.deviceChallengeHash) {
      throw new UnauthorizedException(
        'Проверочная последовательность рабочего места не совпадает',
      );
    }
    await this.trustedDevices.verifyWorkstationProof(
      row.trustedDevice.id,
      challenge,
      Buffer.from(proof.signature, 'base64'),
    );
    const runSecret = randomBytes(32).toString('base64url');
    const runSecretHash = this.hash(runSecret);
    const invalidatedEnrollmentSecretHash = this.hash(
      randomBytes(32).toString('base64url'),
    );
    const claimedAt = new Date();
    const claimedIp = this.normalizeIp(ipAddress);
    const claimed = await this.enrollments
      .createQueryBuilder()
      .update(SoftwareCertificateEnrollment)
      .set({
        status: 'CLAIMED',
        enrollmentSecretHash: invalidatedEnrollmentSecretHash,
        enrollmentSecretConsumedAt: claimedAt,
        runSecretHash,
        claimedAt,
        claimedIp,
      })
      .where('id = :id', { id: row.id })
      .andWhere("status = 'READY'")
      .andWhere('enrollment_secret_hash = :enrollmentSecretHash', {
        enrollmentSecretHash: row.enrollmentSecretHash,
      })
      .andWhere('expires_at > now()')
      .execute();
    if (claimed.affected !== 1) {
      throw new ConflictException(
        'Одноразовый файл уже использован или заявка изменила состояние',
      );
    }
    row.status = 'CLAIMED';
    row.enrollmentSecretHash = invalidatedEnrollmentSecretHash;
    row.enrollmentSecretConsumedAt = claimedAt;
    row.runSecretHash = runSecretHash;
    row.claimedAt = claimedAt;
    row.claimedIp = claimedIp;
    await this.recordAgentEvent(
      row,
      'SOFTWARE_CERTIFICATE_ENROLLMENT_CLAIMED',
      ipAddress,
    );
    return { runSecret, username: row.username };
  }

  async submitCsr(
    id: string,
    runSecret: string,
    input: {
      csrPem: string;
      keyProtection: SoftwareCertificateKeyDeclaration;
    },
    ipAddress?: string,
  ): Promise<{
    certificate: string;
    certificateChain: string;
    challenge: string;
    serialNumber: string;
  }> {
    const row = await this.loadSensitive(id);
    this.requireStatus(row, 'CLAIMED');
    this.requireRun(row, runSecret, ipAddress);
    const keyProtection = this.validateKeyProtection(row, input.keyProtection);
    await this.ldapService.findIdentity(row.username);
    await this.certificates.assertIssuanceAllowed(row.username);
    const issued = this.signCsr(row.username, input.csrPem, row.validityDays);
    const certificate = new X509Certificate(issued.certificate);
    const challenge = randomBytes(32);
    row.status = 'CERTIFICATE_ISSUED';
    row.csrPem = input.csrPem;
    row.certificatePem = issued.certificate;
    row.certificateChainPem = issued.chain;
    row.certificateSerial = normalizeCertificateSerialNumber(
      certificate.serialNumber,
    );
    row.certificateFingerprint = createHash('sha256')
      .update(certificate.raw)
      .digest('base64url');
    row.certificateNotAfter = new Date(certificate.validTo);
    row.keyPlatform = input.keyProtection.platform;
    row.keyProvider = input.keyProtection.provider;
    row.keyProtection = keyProtection;
    // The official installers enforce TPM-backed non-exportable keys and the
    // proof below demonstrates possession. EK/AK evidence is not verified yet,
    // so this must not be promoted to TPM_ATTESTED.
    row.keyAttestationLevel = 'TPM_DECLARED';
    row.proofChallengeHash = this.hashBytes(challenge);
    row.proofExpiresAt = new Date(Date.now() + 5 * 60 * 1000);
    await this.enrollments.save(row);
    await this.recordAgentEvent(
      row,
      'SOFTWARE_CERTIFICATE_ENROLLMENT_ISSUED',
      ipAddress,
    );
    return {
      certificate: issued.certificate,
      certificateChain: issued.chain,
      challenge: challenge.toString('base64'),
      serialNumber: row.certificateSerial,
    };
  }

  async complete(
    id: string,
    runSecret: string,
    proof: { challenge: string; signature: string },
    ipAddress?: string,
  ): Promise<SoftwareCertificateEnrollmentSummary> {
    const row = await this.loadSensitive(id);
    this.requireStatus(row, 'CERTIFICATE_ISSUED');
    this.requireRun(row, runSecret, ipAddress);
    if (!row.proofExpiresAt || row.proofExpiresAt.getTime() <= Date.now()) {
      throw new UnauthorizedException(
        'Срок подтверждения установки сертификата истёк',
      );
    }
    const challenge = Buffer.from(proof.challenge, 'base64');
    if (this.hashBytes(challenge) !== row.proofChallengeHash) {
      throw new UnauthorizedException(
        'Проверочная последовательность сертификата не совпадает',
      );
    }
    if (!row.certificatePem)
      throw new ServiceUnavailableException(
        'Выпущенный сертификат отсутствует',
      );
    const certificate = new X509Certificate(row.certificatePem);
    if (
      !verifySignature(
        'sha256',
        challenge,
        certificate.publicKey,
        Buffer.from(proof.signature, 'base64'),
      )
    ) {
      throw new UnauthorizedException(
        'Рабочее место не подтвердило владение закрытым ключом пользователя',
      );
    }
    await this.certificates.registerIssuedPublicCertificate(
      row.username,
      row.certificatePem,
    );
    row.status = 'COMPLETED';
    row.completedAt = new Date();
    row.runSecretHash = null;
    row.proofChallengeHash = null;
    row.proofExpiresAt = null;
    const saved = await this.enrollments.save(row);
    await this.recordAgentEvent(
      saved,
      'SOFTWARE_CERTIFICATE_ENROLLMENT_COMPLETED',
      ipAddress,
    );
    return this.toSummary(saved);
  }

  async abort(
    id: string,
    secret: string,
    message: string | undefined,
    ipAddress?: string,
  ): Promise<void> {
    const row = await this.loadSensitive(id);
    if (['COMPLETED', 'FAILED', 'EXPIRED'].includes(row.status)) return;
    const accepted = row.enrollmentSecretConsumedAt
      ? row.runSecretHash !== null && this.matches(secret, row.runSecretHash)
      : this.matches(secret, row.enrollmentSecretHash);
    if (!accepted)
      throw new UnauthorizedException('Одноразовый билет недействителен');
    row.status = 'FAILED';
    row.failureMessage = (
      message?.trim() || 'Установка прервана на рабочем месте'
    ).slice(0, 500);
    row.completedAt = new Date();
    row.enrollmentSecretConsumedAt ??= new Date();
    row.runSecretHash = null;
    await this.enrollments.save(row);
    await this.recordAgentEvent(
      row,
      'SOFTWARE_CERTIFICATE_ENROLLMENT_FAILED',
      ipAddress,
    );
  }

  private signCsr(
    username: string,
    csrPem: string,
    validityDays: number,
  ): { certificate: string; chain: string } {
    if (
      !/^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----[\s\S]+-----END (?:NEW )?CERTIFICATE REQUEST-----\s*$/.test(
        csrPem,
      )
    ) {
      throw new ConflictException('Получен некорректный запрос PKCS#10');
    }
    const certificateDirectory = resolve(process.cwd(), 'certs');
    const openssl = 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe';
    const caCertificate = resolve(certificateDirectory, 'ca-cert.pem');
    const caKey = resolve(certificateDirectory, 'ca-key.pem');
    const caSerial = resolve(certificateDirectory, 'ca-cert.srl');
    for (const path of [openssl, caCertificate, caKey]) {
      if (!existsSync(path))
        throw new ServiceUnavailableException(
          `Не найден файл выпуска сертификата: ${path}`,
        );
    }
    const directory = mkdtempSync(
      resolve(tmpdir(), 'pam-workstation-certificate-'),
    );
    try {
      const csrPath = resolve(directory, 'request.csr');
      const extensionPath = resolve(directory, 'client.ext');
      const certificatePath = resolve(directory, 'client-cert.pem');
      writeFileSync(csrPath, csrPem, { encoding: 'utf8', mode: 0o600 });
      const subject = execFileSync(
        openssl,
        ['req', '-in', csrPath, '-noout', '-subject', '-verify'],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      );
      const normalizedSubject = subject.replace(/\s/g, '').toLowerCase();
      if (!normalizedSubject.endsWith(`subject=cn=${username}`)) {
        throw new ConflictException(
          'Имя пользователя в запросе сертификата не совпадает с заявкой',
        );
      }
      writeFileSync(
        extensionPath,
        [
          'basicConstraints=critical,CA:FALSE',
          'keyUsage=critical,digitalSignature,keyEncipherment',
          'extendedKeyUsage=clientAuth',
          `subjectAltName=URI:urn:pam:user:${username}`,
          '',
        ].join('\n'),
        { encoding: 'utf8', mode: 0o600 },
      );
      execFileSync(
        openssl,
        [
          'x509',
          '-req',
          '-sha256',
          '-in',
          csrPath,
          '-CA',
          caCertificate,
          '-CAkey',
          caKey,
          '-days',
          String(validityDays),
          '-extfile',
          extensionPath,
          '-out',
          certificatePath,
          ...(existsSync(caSerial)
            ? ['-CAserial', caSerial]
            : ['-CAcreateserial']),
        ],
        { stdio: 'pipe' },
      );
      return {
        certificate: readFileSync(certificatePath, 'utf8'),
        chain: readFileSync(caCertificate, 'utf8'),
      };
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }

  private validateKeyProtection(
    row: SoftwareCertificateEnrollment,
    declaration: SoftwareCertificateKeyDeclaration,
  ): SoftwareCertificateKeyProtection {
    if (
      declaration.format !== 'PAM_TPM_DECLARATION_V1' ||
      declaration.hardwareBacked !== true ||
      declaration.exportable !== false ||
      !declaration.keyReference?.trim() ||
      declaration.keyReference.length > 512
    ) {
      throw new UnauthorizedException(
        'Рабочее место не подтвердило создание неэкспортируемого TPM-ключа',
      );
    }
    if (declaration.platform !== row.trustedDevice.platform) {
      throw new UnauthorizedException(
        'Платформа TPM-ключа не соответствует выбранному рабочему месту',
      );
    }
    if (
      declaration.platform === 'WINDOWS' &&
      declaration.provider === 'Microsoft Platform Crypto Provider'
    ) {
      return 'WINDOWS_TPM';
    }
    if (
      declaration.platform === 'LINUX' &&
      declaration.provider === 'tpm2-openssl'
    ) {
      return 'LINUX_TPM2';
    }
    throw new UnauthorizedException(
      'Заявленный криптографический провайдер не поддерживает требуемую TPM-защиту',
    );
  }

  private async loadSensitive(
    id: string,
  ): Promise<SoftwareCertificateEnrollment> {
    await this.expireStaleEnrollments(undefined, id);
    const row = await this.enrollments
      .createQueryBuilder('enrollment')
      .leftJoinAndSelect('enrollment.trustedDevice', 'trustedDevice')
      .addSelect([
        'enrollment.enrollmentSecretHash',
        'enrollment.runSecretHash',
        'enrollment.deviceChallengeHash',
        'enrollment.csrPem',
        'enrollment.certificatePem',
        'enrollment.certificateChainPem',
        'enrollment.proofChallengeHash',
      ])
      .where('enrollment.id = :id', { id })
      .getOne();
    if (!row)
      throw new NotFoundException('Заявка автоматической установки не найдена');
    return row;
  }

  private requireStatus(
    row: SoftwareCertificateEnrollment,
    status: string,
  ): void {
    if (row.status === 'EXPIRED') {
      throw new UnauthorizedException('Срок одноразового файла истёк');
    }
    if (row.status !== status)
      throw new ConflictException(
        'Одноразовый файл уже использован или заявка изменила состояние',
      );
  }

  private requireNotExpired(row: SoftwareCertificateEnrollment): void {
    if (row.expiresAt.getTime() <= Date.now())
      throw new UnauthorizedException('Срок одноразового файла истёк');
  }

  private requireSecret(value: string, expected: string): void {
    if (!this.matches(value, expected))
      throw new UnauthorizedException('Одноразовый билет недействителен');
  }

  private requireRun(
    row: SoftwareCertificateEnrollment,
    secret: string,
    ipAddress?: string,
  ): void {
    this.requireNotExpired(row);
    if (!row.runSecretHash || !this.matches(secret, row.runSecretHash))
      throw new UnauthorizedException('Сеанс установки недействителен');
    if (
      row.claimedIp &&
      this.normalizeIp(ipAddress) &&
      row.claimedIp !== this.normalizeIp(ipAddress)
    )
      throw new UnauthorizedException(
        'Сеанс установки используется с другого адреса',
      );
  }

  private async expireStaleEnrollments(
    username?: string,
    id?: string,
  ): Promise<void> {
    const query = this.enrollments
      .createQueryBuilder()
      .update(SoftwareCertificateEnrollment)
      .set({
        status: 'EXPIRED',
        enrollmentSecretHash: this.hash(randomBytes(32).toString('base64url')),
        enrollmentSecretConsumedAt: () =>
          'COALESCE(enrollment_secret_consumed_at, now())',
        runSecretHash: null,
        proofChallengeHash: null,
        proofExpiresAt: null,
        completedAt: () => 'COALESCE(completed_at, now())',
        failureMessage: 'Срок одноразового файла истёк',
      })
      .where(
        "status IN ('PENDING_APPROVAL', 'APPROVED', 'READY', 'CLAIMED', 'CERTIFICATE_ISSUED')",
      )
      .andWhere('expires_at <= now()');
    if (username) query.andWhere('username = :username', { username });
    if (id) query.andWhere('id = :id', { id });
    await query.execute();
  }

  private matches(value: string, expected: string): boolean {
    const actual = Buffer.from(this.hash(value));
    const wanted = Buffer.from(expected);
    return actual.length === wanted.length && timingSafeEqual(actual, wanted);
  }

  private hash(value: string): string {
    return createHash('sha256').update(value, 'utf8').digest('base64url');
  }

  private hashBytes(value: Buffer): string {
    return createHash('sha256').update(value).digest('base64url');
  }

  private normalizeIp(value?: string): string | null {
    return value?.replace(/^::ffff:/i, '') ?? null;
  }

  private agentUrl(): string {
    const configured =
      process.env.ENROLLMENT_AGENT_PUBLIC_URL ?? 'https://localhost:3543';
    try {
      const url = new URL(configured);
      if (url.protocol !== 'https:' || url.username || url.password) {
        throw new Error('invalid enrollment URL');
      }
      if (['localhost', '127.0.0.1'].includes(url.hostname)) {
        const deviceLoginUrl = process.env.DEVICE_MTLS_USER_LOGIN_URL;
        if (deviceLoginUrl) url.hostname = new URL(deviceLoginUrl).hostname;
      }
      return url.toString().replace(/\/$/, '');
    } catch {
      throw new ServiceUnavailableException(
        'Публичный HTTPS URL службы установки сертификатов настроен неверно',
      );
    }
  }

  private async recordAgentEvent(
    row: SoftwareCertificateEnrollment,
    eventTypeCode: AuditEventTypeCode,
    ipAddress?: string,
  ): Promise<void> {
    await this.auditService.record({
      correlationId: row.id || randomUUID(),
      eventTypeCode,
      resultCode: eventTypeCode.endsWith('FAILED') ? 'ERROR' : 'SUCCESS',
      severityCode: eventTypeCode.endsWith('FAILED') ? 'WARN' : 'INFO',
      actionCode: 'issue_certificate',
      objectTypeCode: 'CLIENT_CERTIFICATE',
      actorUsername: row.username,
      objectName: row.username,
      ipAddress,
      message: row.failureMessage ?? undefined,
    });
  }

  private toSummary(
    row: SoftwareCertificateEnrollment,
  ): SoftwareCertificateEnrollmentSummary {
    return {
      id: row.id,
      username: row.username,
      trustedDeviceId: row.trustedDevice.id,
      trustedDeviceName: row.trustedDevice.name,
      trustedDevicePlatform: row.trustedDevice
        .platform as SoftwareCertificateKeyPlatform,
      status: row.status,
      requestedBy: row.requestedBy,
      requestedAt: row.requestedAt.toISOString(),
      decidedBy: row.decidedBy,
      decidedAt: row.decidedAt?.toISOString() ?? null,
      decisionComment: row.decisionComment,
      expiresAt: row.expiresAt.toISOString(),
      certificateSerial: row.certificateSerial,
      certificateNotAfter: row.certificateNotAfter?.toISOString() ?? null,
      keyProtection: row.keyProtection,
      keyAttestationLevel: row.keyAttestationLevel,
      failureMessage: row.failureMessage,
    };
  }
}
