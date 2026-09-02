import { X509Certificate, randomUUID } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  readdirSync,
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
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from '../auth/certificate-revocation.service';
import { RevokedClientCertificate } from '../auth/revoked-client-certificate.entity';
import { LdapUserIdentity } from '../ldap/ldap.service';

export interface CertificateRevocationSummary {
  serialNumber: string;
  commonName: string | null;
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

interface KnownCertificate {
  serialNumber: string;
  commonName: string | null;
  validFrom: Date;
  validTo: Date;
}

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

@Injectable()
export class CertificateAdministrationService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
  ) {}

  async findKnownCertificates(): Promise<CertificateRevocationSummary[]> {
    const certificates = this.readKnownCertificates().filter((certificate) =>
      this.isUserCertificate(certificate),
    );
    const records = await this.dataSource
      .getRepository(RevokedClientCertificate)
      .find();
    const recordsBySerialNumber = new Map(
      records.map((record) => [record.serialNumber, record]),
    );

    return certificates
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

  private isUserCertificate(certificate: KnownCertificate): boolean {
    const commonName = certificate.commonName?.toLowerCase() ?? '';

    return (
      !commonName.startsWith('password-manager-backend-') &&
      !commonName.startsWith('pam-enrollment-station-')
    );
  }

  async revoke(
    serialNumber: string,
    context: AdministrationContext,
  ): Promise<CertificateRevocationSummary> {
    const normalizedSerialNumber =
      normalizeCertificateSerialNumber(serialNumber);
    const certificate = this.readKnownCertificates().find(
      (candidate) => candidate.serialNumber === normalizedSerialNumber,
    );

    if (!certificate) {
      throw new NotFoundException('Клиентский сертификат не найден');
    }

    return this.dataSource.transaction(async (entityManager) => {
      const repository = entityManager.getRepository(RevokedClientCertificate);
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
  }

  async suspend(
    serialNumber: string,
    context: AdministrationContext,
  ): Promise<CertificateRevocationSummary> {
    const normalizedSerialNumber =
      normalizeCertificateSerialNumber(serialNumber);
    const certificate = this.readKnownCertificates().find(
      (candidate) => candidate.serialNumber === normalizedSerialNumber,
    );

    if (!certificate) {
      throw new NotFoundException('Клиентский сертификат не найден');
    }

    return this.dataSource.transaction(async (entityManager) => {
      const repository = entityManager.getRepository(RevokedClientCertificate);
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

      const record = repository.create({
        ...(existing ?? {}),
        serialNumber: certificate.serialNumber,
        commonName: certificate.commonName,
        reason: null,
        active: true,
        lifecycleStatus: 'SUSPENDED',
        revokedAt: new Date(),
        restoredAt: null,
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
  }

  async restore(
    serialNumber: string,
    context: AdministrationContext,
  ): Promise<CertificateRevocationSummary> {
    const normalizedSerialNumber =
      normalizeCertificateSerialNumber(serialNumber);

    return this.dataSource.transaction(async (entityManager) => {
      const repository = entityManager.getRepository(RevokedClientCertificate);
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

      const certificate = this.readKnownCertificates().find(
        (candidate) => candidate.serialNumber === normalizedSerialNumber,
      );

      if (!certificate) {
        throw new NotFoundException('Клиентский сертификат не найден');
      }

      record.active = false;
      record.lifecycleStatus = 'RESTORED';
      record.restoredAt = new Date();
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
          message: 'Сертификат восстановлен администратором',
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

  private readKnownCertificates(): KnownCertificate[] {
    const certificateDirectory = resolve(process.cwd(), 'certs');

    try {
      return readdirSync(certificateDirectory, { withFileTypes: true })
        .filter(
          (entry) =>
            entry.isFile() &&
            entry.name.endsWith('-cert.pem') &&
            entry.name !== 'resource-gateway-client-cert.pem',
        )
        .map((entry) => {
          const certificate = new X509Certificate(
            readFileSync(resolve(certificateDirectory, entry.name)),
          );

          if (!certificate.keyUsage?.includes('1.3.6.1.5.5.7.3.2')) {
            return undefined;
          }

          const serialNumber = normalizeCertificateSerialNumber(
            certificate.serialNumber,
          );
          const commonName =
            certificate.subject
              .split(/\r?\n/)
              .find((part) => part.startsWith('CN='))
              ?.slice(3)
              .trim() ?? null;

          return {
            serialNumber,
            commonName,
            validFrom: new Date(certificate.validFrom),
            validTo: new Date(certificate.validTo),
          } satisfies KnownCertificate;
        })
        .filter(
          (certificate): certificate is KnownCertificate =>
            certificate !== undefined,
        );
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось получить реестр клиентских сертификатов',
      );
    }
  }

  private toSummary(
    certificate: KnownCertificate,
    record?: RevokedClientCertificate,
  ): CertificateRevocationSummary {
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
      status,
      validFrom: certificate.validFrom,
      validTo: certificate.validTo,
      revokedAt: record?.revokedAt ?? null,
      restoredAt: record?.restoredAt ?? null,
    };
  }
}
