import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { In, Repository } from 'typeorm';

import { normalizeCertificateSerialNumber } from './certificate-serial';
import { DemoCertificateRegistryService } from './demo-certificate-registry.service';
import { DemoCertificateRevocationService } from './demo-certificate-revocation.service';
import { isHardwareAdminCertificateAllowed } from './hardware-admin-certificate-policy';
import { HardwareToken } from './hardware-token.entity';
import { TestingCertificateRegistryService } from './testing-certificate-registry.service';

@Injectable()
export class UserCertificateSelectionService {
  constructor(
    @InjectRepository(HardwareToken)
    private readonly tokens: Repository<HardwareToken>,
    private readonly demoCertificates: DemoCertificateRegistryService,
    private readonly demoRevocations: DemoCertificateRevocationService,
    private readonly testingCertificates: TestingCertificateRegistryService,
  ) {}

  async listAllowedSerials(): Promise<string[]> {
    const now = new Date();
    const boundTokens = await this.tokens.find({
      where: {
        status: In(['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED']),
      },
      select: {
        ownerUsername: true,
        certificateSerial: true,
        certificateNotAfter: true,
        status: true,
      },
    });
    const boundOwners = new Set(
      boundTokens.map((token) => token.ownerUsername.trim().toLowerCase()),
    );
    const serials = new Set(
      boundTokens
        .filter(
          (token) =>
            ['FIRST_USE_PENDING', 'ACTIVE'].includes(token.status) &&
            token.certificateNotAfter > now &&
            isHardwareAdminCertificateAllowed(
              token.ownerUsername.trim().toLowerCase(),
              token.certificateSerial,
            ),
        )
        .map((token) =>
          normalizeCertificateSerialNumber(token.certificateSerial),
        )
        .filter(Boolean),
    );

    const newestDemoByOwner = new Map<
      string,
      ReturnType<
        DemoCertificateRegistryService['listKnownCertificates']
      >[number]
    >();
    for (const certificate of this.demoCertificates.listKnownCertificates()) {
      const owner = certificate.commonName?.trim().toLowerCase();
      const serial = normalizeCertificateSerialNumber(certificate.serialNumber);
      if (
        !owner ||
        !serial ||
        certificate.validFrom > now ||
        certificate.validTo <= now ||
        boundOwners.has(owner) ||
        (await this.demoRevocations.isRevoked(serial))
      ) {
        continue;
      }
      const current = newestDemoByOwner.get(owner);
      if (!current || current.validFrom < certificate.validFrom) {
        newestDemoByOwner.set(owner, certificate);
      }
    }
    for (const certificate of newestDemoByOwner.values()) {
      serials.add(normalizeCertificateSerialNumber(certificate.serialNumber));
    }
    for (const serialNumber of this.testingCertificates.listAllowedSerials()) {
      serials.add(normalizeCertificateSerialNumber(serialNumber));
    }
    return [...serials].sort();
  }
}
