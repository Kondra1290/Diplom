import { X509Certificate, randomUUID } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import {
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
  status: 'ACTIVE' | 'REVOKED' | 'EXPIRED' | 'NOT_YET_VALID';
  validFrom: Date;
  validTo: Date;
  revokedAt: Date | null;
  restoredAt: Date | null;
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
    const certificates = this.readKnownCertificates();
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
      const record = repository.create({
        ...(existing ?? {}),
        serialNumber: certificate.serialNumber,
        commonName: certificate.commonName,
        reason: null,
        active: true,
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

      const certificate = this.readKnownCertificates().find(
        (candidate) => candidate.serialNumber === normalizedSerialNumber,
      );

      if (!certificate) {
        throw new NotFoundException('Клиентский сертификат не найден');
      }

      record.active = false;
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
      ? 'REVOKED'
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
