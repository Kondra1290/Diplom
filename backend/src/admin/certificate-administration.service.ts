import { X509Certificate, randomUUID } from 'node:crypto';

import {
  BadRequestException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from '../auth/certificate-revocation.service';
import { RevokedClientCertificate } from '../auth/revoked-client-certificate.entity';
import { LdapUserIdentity } from '../ldap/ldap.service';

export interface CertificateRevocationSummary {
  serialNumber: string;
  commonName: string | null;
  reason: string;
  active: boolean;
  revokedAt: Date;
  restoredAt: Date | null;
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

  parseCertificate(certificatePem: string): {
    serialNumber: string;
    commonName: string | null;
  } {
    try {
      const certificate = new X509Certificate(certificatePem);
      const serialNumber = normalizeCertificateSerialNumber(
        certificate.serialNumber,
      );
      const commonName =
        certificate.subject
          .split(/\r?\n/)
          .find((part) => part.startsWith('CN='))
          ?.slice(3)
          .trim() ?? null;

      if (!serialNumber) {
        throw new Error('Certificate serial number is empty');
      }

      return { serialNumber, commonName };
    } catch {
      throw new BadRequestException(
        'Не удалось прочитать публичный PEM-сертификат',
      );
    }
  }

  async findRecent(limit = 100): Promise<CertificateRevocationSummary[]> {
    const records = await this.dataSource
      .getRepository(RevokedClientCertificate)
      .find({
        order: { revokedAt: 'DESC' },
        take: Math.min(Math.max(limit, 1), 200),
      });

    return records.map((record) => this.toSummary(record));
  }

  async revoke(
    certificate: { serialNumber: string; commonName: string | null },
    reason: string,
    context: AdministrationContext,
  ): Promise<CertificateRevocationSummary> {
    return this.dataSource.transaction(async (entityManager) => {
      const repository = entityManager.getRepository(RevokedClientCertificate);
      const existing = await repository.findOneBy({
        serialNumber: certificate.serialNumber,
      });
      const record = repository.create({
        ...(existing ?? {}),
        serialNumber: certificate.serialNumber,
        commonName: certificate.commonName,
        reason: reason.trim(),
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
          message: reason.trim(),
        },
        entityManager,
      );

      return this.toSummary(saved);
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

      return this.toSummary(saved);
    });
  }

  private toSummary(
    record: RevokedClientCertificate,
  ): CertificateRevocationSummary {
    return {
      serialNumber: record.serialNumber,
      commonName: record.commonName,
      reason: record.reason,
      active: record.active,
      revokedAt: record.revokedAt,
      restoredAt: record.restoredAt,
    };
  }
}
