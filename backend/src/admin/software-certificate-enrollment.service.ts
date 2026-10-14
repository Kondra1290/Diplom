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
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, Repository } from 'typeorm';

import { AuditService, type AuditEventTypeCode } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from '../auth/certificate-serial';
import { LdapService, type LdapUserIdentity } from '../ldap/ldap.service';
import { DemoCertificateAdministrationService } from './certificate-administration.service';
import type { CreateSoftwareCertificateEnrollmentDto } from './dto/software-certificate-enrollment.dto';
import { SoftwareCertificateEnrollment } from './software-certificate-enrollment.entity';
import { TrustedDeviceService } from './trusted-device.service';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

export interface SoftwareCertificateEnrollmentTicket {
  enrollment: SoftwareCertificateEnrollmentSummary;
  enrollmentSecret: string;
  deviceChallenge: string;
  agentApiUrl: string;
}

export interface SoftwareCertificateEnrollmentSummary {
  id: string;
  username: string;
  trustedDeviceId: string;
  trustedDeviceName: string;
  status: string;
  requestedBy: string;
  requestedAt: string;
  expiresAt: string;
  certificateSerial: string | null;
  certificateNotAfter: string | null;
  failureMessage: string | null;
}

@Injectable()
export class SoftwareCertificateEnrollmentService {
  constructor(
    @InjectRepository(SoftwareCertificateEnrollment)
    private readonly enrollments: Repository<SoftwareCertificateEnrollment>,
    private readonly dataSource: DataSource,
    private readonly ldapService: LdapService,
    private readonly trustedDevices: TrustedDeviceService,
    private readonly certificates: DemoCertificateAdministrationService,
    private readonly auditService: AuditService,
  ) {}

  async list(): Promise<SoftwareCertificateEnrollmentSummary[]> {
    return (
      await this.enrollments.find({ order: { requestedAt: 'DESC' }, take: 100 })
    ).map((row) => this.toSummary(row));
  }

  async create(
    input: CreateSoftwareCertificateEnrollmentDto,
    context: AdministrationContext,
  ): Promise<SoftwareCertificateEnrollmentTicket> {
    const username = input.username.trim().toLowerCase();
    await this.ldapService.findIdentity(username);
    await this.certificates.assertIssuanceAllowed(username);
    const devices = await this.trustedDevices.list();
    const device = devices.find((item) => item.id === input.trustedDeviceId);
    if (!device)
      throw new NotFoundException('Доверенное устройство не найдено');
    if (
      device.status !== 'ACTIVE' ||
      device.platform !== 'WINDOWS' ||
      !['TPM_DECLARED', 'TPM_ATTESTED'].includes(device.assuranceLevel)
    ) {
      throw new ConflictException(
        'Для автоматической установки выберите активное доверенное Windows-устройство с TPM',
      );
    }
    if (
      await this.enrollments.exists({
        where: [
          { username, status: 'READY' },
          { username, status: 'CLAIMED' },
          { username, status: 'CERTIFICATE_ISSUED' },
        ],
      })
    ) {
      throw new ConflictException(
        'Для пользователя уже подготовлен незавершённый файл автоматической установки',
      );
    }

    const enrollmentSecret = randomBytes(32).toString('base64url');
    const deviceChallenge = randomBytes(32);
    const row = this.enrollments.create({
      username,
      trustedDevice: { id: input.trustedDeviceId } as never,
      status: 'READY',
      requestedBy: context.actor.username,
      expiresAt: new Date(Date.now() + 15 * 60 * 1000),
      validityDays: input.validityDays,
      enrollmentSecretHash: this.hash(enrollmentSecret),
      enrollmentSecretConsumedAt: null,
      runSecretHash: null,
      claimedAt: null,
      claimedIp: null,
      deviceChallengeHash: this.hashBytes(deviceChallenge),
      csrPem: null,
      certificatePem: null,
      certificateChainPem: null,
      certificateSerial: null,
      certificateFingerprint: null,
      certificateNotAfter: null,
      proofChallengeHash: null,
      proofExpiresAt: null,
      completedAt: null,
      failureMessage: null,
    });
    const saved = await this.enrollments.save(row);
    saved.trustedDevice = { id: device.id, name: device.name } as never;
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
      message: `Подготовлен одноразовый файл установки на устройство ${device.name}`,
    });
    return {
      enrollment: this.toSummary(saved),
      enrollmentSecret,
      deviceChallenge: deviceChallenge.toString('base64'),
      agentApiUrl:
        process.env.ENROLLMENT_AGENT_PUBLIC_URL ?? 'https://localhost:3443',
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
    row.status = 'CLAIMED';
    row.enrollmentSecretConsumedAt = new Date();
    row.runSecretHash = this.hash(runSecret);
    row.claimedAt = new Date();
    row.claimedIp = ipAddress ?? null;
    await this.enrollments.save(row);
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
    csrPem: string,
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
    await this.ldapService.findIdentity(row.username);
    await this.certificates.assertIssuanceAllowed(row.username);
    const issued = this.signCsr(row.username, csrPem, row.validityDays);
    const certificate = new X509Certificate(issued.certificate);
    const challenge = randomBytes(32);
    row.status = 'CERTIFICATE_ISSUED';
    row.csrPem = csrPem;
    row.certificatePem = issued.certificate;
    row.certificateChainPem = issued.chain;
    row.certificateSerial = normalizeCertificateSerialNumber(
      certificate.serialNumber,
    );
    row.certificateFingerprint = createHash('sha256')
      .update(certificate.raw)
      .digest('base64url');
    row.certificateNotAfter = new Date(certificate.validTo);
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

  private async loadSensitive(
    id: string,
  ): Promise<SoftwareCertificateEnrollment> {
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
    if (row.claimedIp && ipAddress && row.claimedIp !== ipAddress)
      throw new UnauthorizedException(
        'Сеанс установки используется с другого адреса',
      );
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
      status: row.status,
      requestedBy: row.requestedBy,
      requestedAt: row.requestedAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
      certificateSerial: row.certificateSerial,
      certificateNotAfter: row.certificateNotAfter?.toISOString() ?? null,
      failureMessage: row.failureMessage,
    };
  }
}
