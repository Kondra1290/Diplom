import { X509Certificate } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { Injectable, ServiceUnavailableException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { In, Repository } from 'typeorm';

import { normalizeCertificateSerialNumber } from './certificate-serial';
import { extractPamUserIdentityFromSubjectAltName } from './certificate-identity';
import { DemoCertificateRevocation } from './demo-certificate-revocation.entity';
import {
  type HardwareCertificateEnvironment,
  isConfiguredHardwareAdminCertificate,
} from './hardware-admin-certificate-policy';

export interface KnownDemoCertificate {
  sourceFilename: string;
  serialNumber: string;
  commonName: string;
  validFrom: Date;
  validTo: Date;
}

interface SoftwareCertificateRegistryCandidate {
  sourceFilename: string;
  serialNumber: string;
  commonName: string | null;
}

export function isExcludedFromSoftwareCertificateRegistry(
  candidate: SoftwareCertificateRegistryCandidate,
  environment: HardwareCertificateEnvironment = process.env,
): boolean {
  const normalizedCommonName = candidate.commonName?.trim().toLowerCase() ?? '';

  return (
    normalizedCommonName.startsWith('password-manager-backend-') ||
    normalizedCommonName.startsWith('pam-enrollment-station-') ||
    candidate.sourceFilename.toLowerCase().includes('-rutoken-') ||
    isConfiguredHardwareAdminCertificate(
      normalizedCommonName,
      candidate.serialNumber,
      environment,
    )
  );
}

@Injectable()
export class DemoCertificateRegistryService {
  constructor(
    @InjectRepository(DemoCertificateRevocation)
    private readonly revocations: Repository<DemoCertificateRevocation>,
  ) {}

  listKnownCertificates(): KnownDemoCertificate[] {
    const certificateDirectory = resolve(process.cwd(), 'certs');

    try {
      const certificates = readdirSync(certificateDirectory, {
        withFileTypes: true,
      })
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

          const commonName =
            extractPamUserIdentityFromSubjectAltName(
              certificate.subjectAltName,
            ) ?? null;
          if (!commonName) return undefined;
          const serialNumber = normalizeCertificateSerialNumber(
            certificate.serialNumber,
          );
          if (
            isExcludedFromSoftwareCertificateRegistry({
              sourceFilename: entry.name,
              serialNumber,
              commonName,
            })
          ) {
            return undefined;
          }

          return {
            sourceFilename: entry.name,
            serialNumber,
            commonName,
            validFrom: new Date(certificate.validFrom),
            validTo: new Date(certificate.validTo),
          } satisfies KnownDemoCertificate;
        })
        .filter(
          (certificate): certificate is KnownDemoCertificate =>
            certificate !== undefined,
        );

      // A legacy alias can point to the same public certificate. The registry
      // represents certificates, not filenames, so expose each serial once.
      return [
        ...new Map(
          certificates.map((certificate) => [
            certificate.serialNumber,
            certificate,
          ]),
        ).values(),
      ];
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось получить реестр программных сертификатов',
      );
    }
  }

  async hasBoundCertificateForUser(username: string): Promise<boolean> {
    const normalizedUsername = username.trim().toLowerCase();
    const now = new Date();
    const certificates = this.listKnownCertificates().filter(
      (certificate) =>
        certificate.commonName?.trim().toLowerCase() === normalizedUsername &&
        certificate.validTo > now,
    );

    if (certificates.length === 0) return false;

    try {
      const records = await this.revocations.find({
        where: {
          serialNumber: In(
            certificates.map((certificate) => certificate.serialNumber),
          ),
        },
      });
      const recordsBySerial = new Map(
        records.map((record) => [record.serialNumber, record]),
      );

      return certificates.some((certificate) => {
        const record = recordsBySerial.get(certificate.serialNumber);

        // A suspended certificate remains assigned to the software method so that
        // restoring it cannot silently create two authentication methods.
        return !(record?.active && record.lifecycleStatus === 'REVOKED');
      });
    } catch {
      throw new ServiceUnavailableException(
        'Проверка привязки программного сертификата временно недоступна',
      );
    }
  }
}
