import { X509Certificate } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { Injectable, ServiceUnavailableException } from '@nestjs/common';

import { normalizeCertificateSerialNumber } from './certificate-serial';
import { extractPamUserIdentityFromSubjectAltName } from './certificate-identity';

export interface KnownTestingCertificate {
  sourceFilename: string;
  serialNumber: string;
  commonName: string;
  validFrom: Date;
  validTo: Date;
}

const TESTING_CERTIFICATE_FILENAME =
  /^(?<username>[a-z0-9][a-z0-9._-]{0,63})-testing-cert\.pem$/;

@Injectable()
export class TestingCertificateRegistryService {
  listKnownCertificates(): KnownTestingCertificate[] {
    const directory = resolve(process.cwd(), 'certs', 'testing');
    if (!existsSync(directory)) return [];

    try {
      const testingCa = new X509Certificate(
        readFileSync(resolve(directory, 'testing-ca-cert.pem')),
      );
      const certificates = readdirSync(directory, { withFileTypes: true })
        .filter((entry) => entry.isFile())
        .flatMap((entry) => {
          const filenameMatch = TESTING_CERTIFICATE_FILENAME.exec(entry.name);
          if (!filenameMatch?.groups?.username) return [];

          const certificate = new X509Certificate(
            readFileSync(resolve(directory, entry.name)),
          );
          const commonName = extractPamUserIdentityFromSubjectAltName(
            certificate.subjectAltName,
          );
          const organizationalUnit = this.subjectValue(
            certificate.subject,
            'OU',
          );
          const filenameUsername = filenameMatch.groups.username.toLowerCase();

          if (
            commonName !== filenameUsername ||
            organizationalUnit?.toLowerCase() !== 'testing' ||
            !certificate.keyUsage?.includes('1.3.6.1.5.5.7.3.2') ||
            !certificate.verify(testingCa.publicKey)
          ) {
            throw new Error(
              `Invalid testing certificate metadata: ${entry.name}`,
            );
          }

          return [
            {
              sourceFilename: entry.name,
              serialNumber: normalizeCertificateSerialNumber(
                certificate.serialNumber,
              ),
              commonName: filenameUsername,
              validFrom: new Date(certificate.validFrom),
              validTo: new Date(certificate.validTo),
            } satisfies KnownTestingCertificate,
          ];
        });

      const owners = new Set<string>();
      for (const certificate of certificates) {
        if (owners.has(certificate.commonName)) {
          throw new Error(
            `More than one testing certificate is registered for ${certificate.commonName}`,
          );
        }
        owners.add(certificate.commonName);
      }

      return certificates;
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось проверить скрытый реестр тестовых сертификатов',
      );
    }
  }

  isAllowed(identity: string, serialNumber: string): boolean {
    const normalizedIdentity = identity.trim().toLowerCase();
    const normalizedSerial = normalizeCertificateSerialNumber(serialNumber);
    const now = new Date();

    return this.listKnownCertificates().some(
      (certificate) =>
        certificate.commonName === normalizedIdentity &&
        certificate.serialNumber === normalizedSerial &&
        certificate.validFrom <= now &&
        certificate.validTo > now,
    );
  }

  listAllowedSerials(): string[] {
    const now = new Date();
    return this.listKnownCertificates()
      .filter(
        (certificate) =>
          certificate.validFrom <= now && certificate.validTo > now,
      )
      .map((certificate) => certificate.serialNumber)
      .sort();
  }

  private subjectValue(subject: string, attribute: string): string | null {
    const prefix = `${attribute}=`;
    return (
      subject
        .split(/\r?\n/)
        .find((part) => part.startsWith(prefix))
        ?.slice(prefix.length)
        .trim() ?? null
    );
  }
}
