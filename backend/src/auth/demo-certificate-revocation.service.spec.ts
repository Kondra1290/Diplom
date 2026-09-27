import { getRepositoryToken } from '@nestjs/typeorm';
import { Test } from '@nestjs/testing';

import { normalizeCertificateSerialNumber } from './certificate-serial';
import { DemoCertificateRevocation } from './demo-certificate-revocation.entity';
import { DemoCertificateRevocationService } from './demo-certificate-revocation.service';

describe('DemoCertificateRevocationService', () => {
  const repository = {
    exists: jest.fn(),
  };
  let service: DemoCertificateRevocationService;

  beforeEach(async () => {
    jest.clearAllMocks();

    const module = await Test.createTestingModule({
      providers: [
        DemoCertificateRevocationService,
        {
          provide: getRepositoryToken(DemoCertificateRevocation),
          useValue: repository,
        },
      ],
    }).compile();

    service = module.get(DemoCertificateRevocationService);
  });

  it('normalizes a TLS certificate serial number', () => {
    expect(normalizeCertificateSerialNumber('01:ab:CD')).toBe('01ABCD');
  });

  it('checks only active local demonstration revocations', async () => {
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
