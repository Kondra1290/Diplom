import { X509Certificate, randomUUID } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { execFileSync } from 'node:child_process';

import {
  ConflictException,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { DataSource, In } from 'typeorm';

import { AccessSessionService } from '../access/access-session.service';
import { AuditService } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from '../auth/certificate-serial';
import { extractPamUserIdentityFromSubjectAltName } from '../auth/certificate-identity';
import {
  DemoCertificateRegistryService,
  KnownDemoCertificate,
} from '../auth/demo-certificate-registry.service';
import { DemoCertificateRevocation } from '../auth/demo-certificate-revocation.entity';
import { HardwareTokenValidationService } from '../auth/hardware-token-validation.service';
import { HardwareToken } from '../auth/hardware-token.entity';
import { TrustedDeviceAccessService } from '../auth/trusted-device-access.service';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';

export interface DemoCertificateRevocationSummary {
  serialNumber: string;
  commonName: string | null;
  certificateKind: 'SOFTWARE_DEMO';
  revocationScope: 'LOCAL_PROJECT_ONLY';
  status: 'ACTIVE' | 'SUSPENDED' | 'REVOKED' | 'EXPIRED' | 'NOT_YET_VALID';
  validFrom: Date;
  validTo: Date;
  revokedAt: Date | null;
  restoredAt: Date | null;
}

export interface IssuedClientCertificate {
  commonName: string;
  serialNumber: string;
  validFrom: Date;
  validTo: Date;
  filename: string;
  pfx: Buffer;
}

export interface ClientAuthenticationBindingSummary {
  id: string;
  kind: 'TOKEN' | 'CERTIFICATE';
  username: string | null;
  serialNumber: string;
  boundAt: Date | null;
  endsAt: Date;
  lastSuspendedAt: Date | null;
  lastRestoredAt: Date | null;
  status: 'PENDING' | 'VALID' | 'SUSPENDED' | 'REVOKED';
  userExists: boolean;
}

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

@Injectable()
export class DemoCertificateAdministrationService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
    private readonly hardwareTokens: HardwareTokenValidationService,
    private readonly demoCertificates: DemoCertificateRegistryService,
    private readonly ldapService: LdapService,
    private readonly accessSessions: AccessSessionService,
    private readonly trustedDeviceSessions: TrustedDeviceAccessService,
  ) {}

  async findKnownDemoCertificates(): Promise<
    DemoCertificateRevocationSummary[]
  > {
    const certificates = await this.readKnownDemoCertificates();
    const records = await this.dataSource
      .getRepository(DemoCertificateRevocation)
      .find();
    const recordsBySerialNumber = new Map(
      records.map((record) => [record.serialNumber, record]),
    );

    return certificates
      .filter((certificate) => {
        const record = recordsBySerialNumber.get(certificate.serialNumber);
        if (record?.active && record.lifecycleStatus === 'REVOKED') {
          this.removeCertificateFile(certificate);
          return false;
        }
        return true;
      })
      .map((certificate) =>
        this.toSummary(
          certificate,
          recordsBySerialNumber.get(certificate.serialNumber),
        ),
      )
      .sort((left, right) =>
        (left.commonName ?? left.serialNumber).localeCompare(
          right.commonName ?? right.serialNumber,
        ),
      );
  }

  async findAuthenticationBindings(): Promise<
    ClientAuthenticationBindingSummary[]
  > {
    const certificates = await this.readKnownDemoCertificates();
    const [records, tokens] = await Promise.all([
      this.dataSource.getRepository(DemoCertificateRevocation).find(),
      this.dataSource.getRepository(HardwareToken).find({
        order: { createdAt: 'DESC' },
      }),
    ]);
    const recordsBySerial = new Map(
      records.map((record) => [record.serialNumber, record]),
    );
    const certificateSerials = new Set(
      certificates.map((certificate) => certificate.serialNumber),
    );
    const now = new Date();

    const certificateBindings = certificates.map((certificate) => {
      const record = recordsBySerial.get(certificate.serialNumber);
      const status: ClientAuthenticationBindingSummary['status'] =
        record?.active && record.lifecycleStatus === 'SUSPENDED'
          ? 'SUSPENDED'
          : (record?.active && record.lifecycleStatus === 'REVOKED') ||
              certificate.validTo <= now
            ? 'REVOKED'
            : 'VALID';
      return {
        id: `certificate:${certificate.serialNumber}`,
        kind: 'CERTIFICATE' as const,
        username: certificate.commonName,
        serialNumber: certificate.serialNumber,
        boundAt: certificate.validFrom,
        endsAt:
          status === 'REVOKED' && record?.revokedAt
            ? record.revokedAt
            : certificate.validTo,
        lastSuspendedAt:
          record?.lastSuspendedAt ??
          (record?.lifecycleStatus === 'SUSPENDED' ||
          record?.lifecycleStatus === 'RESTORED'
            ? record.revokedAt
            : null),
        lastRestoredAt: record?.lastRestoredAt ?? record?.restoredAt ?? null,
        status,
        userExists: false,
      } satisfies ClientAuthenticationBindingSummary;
    });

    const removedCertificateBindings = records
      .filter(
        (record) =>
          record.lifecycleStatus === 'REVOKED' &&
          !certificateSerials.has(record.serialNumber),
      )
      .map(
        (record) =>
          ({
            id: `certificate:${record.serialNumber}`,
            kind: 'CERTIFICATE' as const,
            username: record.commonName,
            serialNumber: record.serialNumber,
            boundAt: record.certificateBoundAt,
            endsAt: record.revokedAt,
            lastSuspendedAt: record.lastSuspendedAt,
            lastRestoredAt: record.lastRestoredAt ?? record.restoredAt,
            status: 'REVOKED' as const,
            userExists: false,
          }) satisfies ClientAuthenticationBindingSummary,
      );

    const tokenBindings = tokens.map(
      (token) =>
        ({
          id: `token:${token.id}`,
          kind: 'TOKEN' as const,
          username: token.ownerUsername,
          serialNumber: token.deviceSerial ?? token.certificateSerial,
          boundAt: token.createdAt,
          endsAt:
            ['UNBOUND', 'REVOKED', 'REPLACED'].includes(token.status) &&
            token.revokedAt
              ? token.revokedAt
              : token.certificateNotAfter,
          lastSuspendedAt: token.lastSuspendedAt ?? token.suspendedAt,
          lastRestoredAt: token.lastRestoredAt,
          status:
            token.status === 'FIRST_USE_PENDING'
              ? ('PENDING' as const)
              : token.status === 'SUSPENDED'
                ? ('SUSPENDED' as const)
                : ['UNBOUND', 'REVOKED', 'REPLACED'].includes(token.status)
                  ? ('REVOKED' as const)
                  : ('VALID' as const),
          userExists: false,
        }) satisfies ClientAuthenticationBindingSummary,
    );

    const bindings = [
      ...certificateBindings,
      ...removedCertificateBindings,
      ...tokenBindings,
    ].sort(
      (left, right) =>
        (right.boundAt?.getTime() ?? 0) - (left.boundAt?.getTime() ?? 0),
    );

    const existingUsernames = await this.ldapService.findExistingUsernames(
      bindings.flatMap((binding) =>
        binding.username ? [binding.username] : [],
      ),
    );

    return bindings.map((binding) => ({
      ...binding,
      userExists: binding.username
        ? existingUsernames.has(binding.username.trim().toLowerCase())
        : false,
    }));
  }

  async findCurrentAuthenticationBindings(): Promise<
    ClientAuthenticationBindingSummary[]
  > {
    const bindings = (await this.findAuthenticationBindings()).filter(
      (binding) => !['PENDING', 'REVOKED'].includes(binding.status),
    );
    const currentByAuthenticationMethod = new Map<
      string,
      ClientAuthenticationBindingSummary
    >();

    for (const binding of bindings) {
      if (!binding.username) continue;
      const key = `${binding.username}:${binding.kind}`;
      const existing = currentByAuthenticationMethod.get(key);
      if (!existing || this.isMoreCurrentBinding(binding, existing)) {
        currentByAuthenticationMethod.set(key, binding);
      }
    }

    return [...currentByAuthenticationMethod.values()].sort((left, right) => {
      const usernameDifference = left.username!.localeCompare(
        right.username!,
        'ru',
      );
      return usernameDifference || left.kind.localeCompare(right.kind);
    });
  }

  private isMoreCurrentBinding(
    candidate: ClientAuthenticationBindingSummary,
    existing: ClientAuthenticationBindingSummary,
  ): boolean {
    const currentStatus = (
      status: ClientAuthenticationBindingSummary['status'],
    ) => (status === 'REVOKED' ? 0 : 1);
    const statusDifference =
      currentStatus(candidate.status) - currentStatus(existing.status);
    if (statusDifference !== 0) return statusDifference > 0;

    return (
      (candidate.boundAt?.getTime() ?? 0) > (existing.boundAt?.getTime() ?? 0)
    );
  }

  private async readKnownDemoCertificates(): Promise<KnownDemoCertificate[]> {
    const hardwareSerials = new Set(
      (await this.hardwareTokens.listRegisteredCertificateSerials()).map(
        normalizeCertificateSerialNumber,
      ),
    );

    return this.demoCertificates
      .listKnownCertificates()
      .filter((certificate) => !hardwareSerials.has(certificate.serialNumber));
  }

  private async findKnownDemoCertificate(
    serialNumber: string,
  ): Promise<KnownDemoCertificate | undefined> {
    const normalized = normalizeCertificateSerialNumber(serialNumber);
    return (await this.readKnownDemoCertificates()).find(
      (candidate) => candidate.serialNumber === normalized,
    );
  }

  private async assertCertificateOwnerExists(
    certificate: KnownDemoCertificate,
  ): Promise<void> {
    if (!certificate.commonName) {
      throw new ConflictException(
        'Нельзя изменить сертификат, для которого не определён владелец',
      );
    }
    const existingUsernames = await this.ldapService.findExistingUsernames([
      certificate.commonName,
    ]);
    if (!existingUsernames.has(certificate.commonName.trim().toLowerCase())) {
      throw new ConflictException(
        'Нельзя изменить сертификат: его владелец отсутствует в OpenLDAP',
      );
    }
  }

  async revoke(
    serialNumber: string,
    context: AdministrationContext,
  ): Promise<DemoCertificateRevocationSummary> {
    const normalizedSerialNumber =
      normalizeCertificateSerialNumber(serialNumber);
    const certificate = await this.findKnownDemoCertificate(
      normalizedSerialNumber,
    );

    if (!certificate) {
      throw new NotFoundException('Программный сертификат не найден');
    }
    await this.assertCertificateOwnerExists(certificate);

    const summary = await this.dataSource.transaction(async (entityManager) => {
      const repository = entityManager.getRepository(DemoCertificateRevocation);
      const existing = await repository.findOneBy({
        serialNumber: certificate.serialNumber,
      });

      if (existing?.lifecycleStatus === 'REVOKED') {
        throw new ConflictException(
          'Клиентский сертификат уже окончательно отозван',
        );
      }

      const record = repository.create({
        ...(existing ?? {}),
        serialNumber: certificate.serialNumber,
        commonName: certificate.commonName,
        reason: null,
        active: true,
        lifecycleStatus: 'REVOKED',
        revokedAt: new Date(),
        restoredAt: null,
        certificateBoundAt: certificate.validFrom,
        certificateValidTo: certificate.validTo,
      });
      const saved = await repository.save(record);

      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'CLIENT_CERTIFICATE_REVOKED',
          resultCode: 'SUCCESS',
          severityCode: 'WARN',
          actionCode: 'revoke_certificate',
          objectTypeCode: 'CLIENT_CERTIFICATE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: certificate.commonName ?? certificate.serialNumber,
          ipAddress: context.ipAddress,
          message: 'Сертификат отозван администратором системы',
        },
        entityManager,
      );

      return this.toSummary(certificate, saved);
    });
    this.removeCertificateFile(certificate);
    if (certificate.commonName) {
      await this.accessSessions.closeUserSessions(certificate.commonName);
      await this.trustedDeviceSessions.revokeUserCertificateSessions(
        certificate.commonName,
        certificate.serialNumber,
      );
    }
    return summary;
  }

  async suspend(
    serialNumber: string,
    context: AdministrationContext,
  ): Promise<DemoCertificateRevocationSummary> {
    const normalizedSerialNumber =
      normalizeCertificateSerialNumber(serialNumber);
    const certificate = await this.findKnownDemoCertificate(
      normalizedSerialNumber,
    );

    if (!certificate) {
      throw new NotFoundException('Программный сертификат не найден');
    }
    await this.assertCertificateOwnerExists(certificate);

    const summary = await this.dataSource.transaction(async (entityManager) => {
      const repository = entityManager.getRepository(DemoCertificateRevocation);
      const existing = await repository.findOneBy({
        serialNumber: certificate.serialNumber,
      });

      if (existing?.lifecycleStatus === 'REVOKED') {
        throw new ConflictException(
          'Окончательно отозванный сертификат нельзя приостановить',
        );
      }

      if (existing?.lifecycleStatus === 'SUSPENDED' && existing.active) {
        return this.toSummary(certificate, existing);
      }

      const suspendedAt = new Date();
      const record = repository.create({
        ...(existing ?? {}),
        serialNumber: certificate.serialNumber,
        commonName: certificate.commonName,
        reason: null,
        active: true,
        lifecycleStatus: 'SUSPENDED',
        revokedAt: suspendedAt,
        restoredAt: null,
        lastSuspendedAt: suspendedAt,
        certificateBoundAt: certificate.validFrom,
        certificateValidTo: certificate.validTo,
      });
      const saved = await repository.save(record);

      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'CLIENT_CERTIFICATE_SUSPENDED',
          resultCode: 'SUCCESS',
          severityCode: 'WARN',
          actionCode: 'suspend_certificate',
          objectTypeCode: 'CLIENT_CERTIFICATE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: certificate.commonName ?? certificate.serialNumber,
          ipAddress: context.ipAddress,
          message: 'Действие клиентского сертификата временно приостановлено',
        },
        entityManager,
      );

      return this.toSummary(certificate, saved);
    });
    if (certificate.commonName) {
      await this.accessSessions.closeUserSessions(certificate.commonName);
      await this.trustedDeviceSessions.revokeUserCertificateSessions(
        certificate.commonName,
        certificate.serialNumber,
      );
    }
    return summary;
  }

  async restore(
    serialNumber: string,
    context: AdministrationContext,
  ): Promise<DemoCertificateRevocationSummary> {
    const normalizedSerialNumber =
      normalizeCertificateSerialNumber(serialNumber);
    const certificate = await this.findKnownDemoCertificate(
      normalizedSerialNumber,
    );

    if (!certificate) {
      throw new NotFoundException('Программный сертификат не найден');
    }
    await this.assertCertificateOwnerExists(certificate);

    return this.dataSource.transaction(async (entityManager) => {
      const repository = entityManager.getRepository(DemoCertificateRevocation);
      const record = await repository.findOneBy({
        serialNumber: normalizedSerialNumber,
      });

      if (!record) {
        throw new NotFoundException(
          'Для сертификата отсутствует история отзыва',
        );
      }

      if (record.lifecycleStatus === 'REVOKED') {
        throw new ConflictException(
          'Окончательно отозванный сертификат восстановить нельзя',
        );
      }

      if (record.lifecycleStatus !== 'SUSPENDED' || !record.active) {
        throw new ConflictException('Сертификат не приостановлен');
      }

      record.active = false;
      record.lifecycleStatus = 'RESTORED';
      record.restoredAt = new Date();
      record.lastRestoredAt = record.restoredAt;
      const saved = await repository.save(record);

      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'CLIENT_CERTIFICATE_RESTORED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'restore_certificate',
          objectTypeCode: 'CLIENT_CERTIFICATE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: record.commonName ?? record.serialNumber,
          ipAddress: context.ipAddress,
          message: 'Сертификат восстановлен после одобрения согласующим',
        },
        entityManager,
      );

      return this.toSummary(certificate, saved);
    });
  }

  async issue(
    username: string,
    pfxPassword: string,
    validityDays: number,
    context: AdministrationContext,
  ): Promise<IssuedClientCertificate> {
    const commonName = username.trim().toLowerCase();
    await this.assertIssuanceAllowed(commonName);

    const certificateDirectory = resolve(process.cwd(), 'certs');
    const caCertificatePath = resolve(certificateDirectory, 'ca-cert.pem');
    const caKeyPath = resolve(certificateDirectory, 'ca-key.pem');
    const caSerialPath = resolve(certificateDirectory, 'ca-cert.srl');
    const opensslPath = 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe';
    const temporaryDirectory = mkdtempSync(
      resolve(tmpdir(), 'password-manager-certificate-'),
    );
    const keyPath = resolve(temporaryDirectory, 'client-key.pem');
    const requestPath = resolve(temporaryDirectory, 'client.csr');
    const extensionPath = resolve(temporaryDirectory, 'client.ext');
    const certificatePath = resolve(temporaryDirectory, 'client-cert.pem');
    const pfxPath = resolve(temporaryDirectory, 'client.pfx');

    try {
      for (const requiredPath of [opensslPath, caCertificatePath, caKeyPath]) {
        if (!existsSync(requiredPath)) {
          throw new ServiceUnavailableException(
            `Не найден обязательный файл выпуска сертификата: ${requiredPath}`,
          );
        }
      }

      writeFileSync(
        extensionPath,
        [
          'basicConstraints=CA:FALSE',
          'keyUsage=digitalSignature,keyEncipherment',
          'extendedKeyUsage=clientAuth',
          `subjectAltName=URI:urn:pam:user:${commonName}`,
          '',
        ].join('\n'),
        { encoding: 'utf8', mode: 0o600 },
      );
      execFileSync(opensslPath, ['genrsa', '-out', keyPath, '2048'], {
        stdio: 'pipe',
      });
      execFileSync(
        opensslPath,
        [
          'req',
          '-new',
          '-sha256',
          '-key',
          keyPath,
          '-subj',
          `/CN=${commonName}`,
          '-out',
          requestPath,
        ],
        { stdio: 'pipe' },
      );

      const signArguments = [
        'x509',
        '-req',
        '-sha256',
        '-in',
        requestPath,
        '-CA',
        caCertificatePath,
        '-CAkey',
        caKeyPath,
        '-days',
        String(validityDays),
        '-extfile',
        extensionPath,
        '-out',
        certificatePath,
        ...(existsSync(caSerialPath)
          ? ['-CAserial', caSerialPath]
          : ['-CAcreateserial']),
      ];
      execFileSync(opensslPath, signArguments, { stdio: 'pipe' });
      execFileSync(
        opensslPath,
        [
          'pkcs12',
          '-export',
          '-out',
          pfxPath,
          '-inkey',
          keyPath,
          '-in',
          certificatePath,
          '-certfile',
          caCertificatePath,
          '-name',
          commonName,
          '-passout',
          'stdin',
        ],
        { input: `${pfxPassword}\n`, stdio: ['pipe', 'pipe', 'pipe'] },
      );

      const certificate = new X509Certificate(readFileSync(certificatePath));
      const serialNumber = normalizeCertificateSerialNumber(
        certificate.serialNumber,
      );
      const publicCertificateFilename = `${commonName}-${serialNumber}-cert.pem`;
      copyFileSync(
        certificatePath,
        resolve(certificateDirectory, publicCertificateFilename),
      );
      await this.removeSupersededCertificates(
        commonName,
        serialNumber,
        certificateDirectory,
      );

      await this.auditService.record({
        correlationId: randomUUID(),
        eventTypeCode: 'CLIENT_CERTIFICATE_ISSUED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'issue_certificate',
        objectTypeCode: 'CLIENT_CERTIFICATE',
        actorUsername: context.actor.username,
        actorRole: context.actor.role,
        actorGroups: context.actor.groups,
        objectName: commonName,
        ipAddress: context.ipAddress,
        message: `Выпущен клиентский сертификат ${serialNumber}`,
      });

      return {
        commonName,
        serialNumber,
        validFrom: new Date(certificate.validFrom),
        validTo: new Date(certificate.validTo),
        filename: `${commonName}.pfx`,
        pfx: readFileSync(pfxPath),
      };
    } catch (error: unknown) {
      if (
        error instanceof NotFoundException ||
        error instanceof ConflictException ||
        error instanceof ServiceUnavailableException
      ) {
        throw error;
      }

      throw new ServiceUnavailableException(
        'Не удалось выпустить клиентский сертификат',
      );
    } finally {
      pfxPassword = '';
      rmSync(temporaryDirectory, { recursive: true, force: true });
    }
  }

  async assertIssuanceAllowed(username: string): Promise<void> {
    const commonName = username.trim().toLowerCase();
    if (await this.hardwareTokens.hasBoundTokenForOwner(commonName)) {
      throw new ConflictException(
        'Для пользователя уже зарегистрирован аппаратный токен; программный сертификат выпускать нельзя. Сначала отзовите привязку токена',
      );
    }
    if (await this.demoCertificates.hasBoundCertificateForUser(commonName)) {
      throw new ConflictException(
        'Для пользователя уже существует действующий программный сертификат; сначала отзовите его перед повторным выпуском',
      );
    }
  }

  async registerIssuedPublicCertificate(
    username: string,
    certificatePem: string,
  ): Promise<KnownDemoCertificate> {
    const commonName = username.trim().toLowerCase();
    // The request and CSR stages perform the same check, but certificate state
    // can change while the workstation is completing proof of possession.
    // Re-check immediately before publishing the certificate so a stale
    // enrollment cannot create a second authentication binding.
    await this.assertIssuanceAllowed(commonName);
    const certificate = new X509Certificate(certificatePem);
    const subjectIdentity = extractPamUserIdentityFromSubjectAltName(
      certificate.subjectAltName,
    );
    if (subjectIdentity !== commonName) {
      throw new ServiceUnavailableException(
        'Выпущенный сертификат содержит неправильный URI SAN пользователя',
      );
    }
    const serialNumber = normalizeCertificateSerialNumber(
      certificate.serialNumber,
    );
    const certificateDirectory = resolve(process.cwd(), 'certs');
    const sourceFilename = `${commonName}-${serialNumber}-cert.pem`;
    writeFileSync(
      resolve(certificateDirectory, sourceFilename),
      certificatePem,
      {
        encoding: 'utf8',
        mode: 0o600,
      },
    );
    await this.removeSupersededCertificates(
      commonName,
      serialNumber,
      certificateDirectory,
    );
    return {
      sourceFilename,
      serialNumber,
      commonName,
      validFrom: new Date(certificate.validFrom),
      validTo: new Date(certificate.validTo),
    };
  }

  private async removeSupersededCertificates(
    commonName: string,
    keepSerialNumber: string,
    certificateDirectory: string,
  ): Promise<void> {
    const canonicalFilename = `${commonName}-${keepSerialNumber}-cert.pem`;
    const superseded = this.demoCertificates
      .listKnownCertificates()
      .filter(
        (certificate) =>
          certificate.commonName?.trim().toLowerCase() === commonName &&
          (certificate.serialNumber !== keepSerialNumber ||
            certificate.sourceFilename !== canonicalFilename),
      );

    for (const certificate of superseded) {
      this.removeCertificateFile(certificate, certificateDirectory);
    }

    if (superseded.length > 0) {
      await this.dataSource.getRepository(DemoCertificateRevocation).delete({
        serialNumber: In(
          superseded.map((certificate) => certificate.serialNumber),
        ),
      });
    }
  }

  private removeCertificateFile(
    certificate: KnownDemoCertificate,
    certificateDirectory = resolve(process.cwd(), 'certs'),
  ): void {
    if (
      !certificate.sourceFilename.endsWith('-cert.pem') ||
      /[\\/]/.test(certificate.sourceFilename)
    ) {
      throw new ServiceUnavailableException(
        'Обнаружено недопустимое имя файла сертификата',
      );
    }

    rmSync(resolve(certificateDirectory, certificate.sourceFilename), {
      force: true,
    });
  }

  private toSummary(
    certificate: KnownDemoCertificate,
    record?: DemoCertificateRevocation,
  ): DemoCertificateRevocationSummary {
    const now = new Date();
    const status = record?.active
      ? record.lifecycleStatus === 'SUSPENDED'
        ? 'SUSPENDED'
        : 'REVOKED'
      : certificate.validFrom > now
        ? 'NOT_YET_VALID'
        : certificate.validTo <= now
          ? 'EXPIRED'
          : 'ACTIVE';

    return {
      serialNumber: certificate.serialNumber,
      commonName: certificate.commonName,
      certificateKind: 'SOFTWARE_DEMO',
      revocationScope: 'LOCAL_PROJECT_ONLY',
      status,
      validFrom: certificate.validFrom,
      validTo: certificate.validTo,
      revokedAt: record?.revokedAt ?? null,
      restoredAt: record?.restoredAt ?? null,
    };
  }
}
