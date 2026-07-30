import { getRepositoryToken } from '@nestjs/typeorm';
import { Test } from '@nestjs/testing';

import {
  CertificateRevocationService,
  normalizeCertificateSerialNumber,
} from './certificate-revocation.service';
import { RevokedClientCertificate } from './revoked-client-certificate.entity';

describe('CertificateRevocationService', () => {
  const repository = {
    exists: jest.fn(),
  };
  let service: CertificateRevocationService;

  beforeEach(async () => {
    jest.clearAllMocks();

    const module = await Test.createTestingModule({
      providers: [
        CertificateRevocationService,
        {
          provide: getRepositoryToken(RevokedClientCertificate),
          useValue: repository,
        },
      ],
    }).compile();

    service = module.get(CertificateRevocationService);
  });

  it('normalizes a TLS certificate serial number', () => {
    expect(normalizeCertificateSerialNumber('01:ab:CD')).toBe('01ABCD');
  });

  it('checks only active revocation records', async () => {
    repository.exists.mockResolvedValue(true);

    await expect(service.isRevoked('01:ab:CD')).resolves.toBe(true);
    expect(repository.exists).toHaveBeenCalledWith({
      where: {
        serialNumber: '01ABCD',
        active: true,
      },
    });
  });

  it('fails closed when the serial number is empty', async () => {
    await expect(service.isRevoked('')).resolves.toBe(true);
    expect(repository.exists).not.toHaveBeenCalled();
  });
});
