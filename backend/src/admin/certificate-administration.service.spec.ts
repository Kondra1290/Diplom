import { BadRequestException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { CertificateAdministrationService } from './certificate-administration.service';

describe('CertificateAdministrationService', () => {
  const dataSource = {
    getRepository: jest.fn(),
    transaction: jest.fn(),
  };
  const auditService = {
    record: jest.fn(),
  };
  let service: CertificateAdministrationService;

  beforeEach(async () => {
    jest.clearAllMocks();

    const module = await Test.createTestingModule({
      providers: [
        CertificateAdministrationService,
        {
          provide: DataSource,
          useValue: dataSource,
        },
        {
          provide: AuditService,
          useValue: auditService,
        },
      ],
    }).compile();

    service = module.get(CertificateAdministrationService);
  });

  it('rejects malformed certificate data', () => {
    expect(() => service.parseCertificate('not-a-certificate')).toThrow(
      BadRequestException,
    );
  });

  it('limits and maps recent revocation history', async () => {
    const find = jest.fn().mockResolvedValue([
      {
        serialNumber: '01AB',
        commonName: 'petrov',
        reason: 'Test',
        active: false,
        revokedAt: new Date('2026-07-30T12:00:00Z'),
        restoredAt: new Date('2026-07-30T12:05:00Z'),
      },
    ]);
    dataSource.getRepository.mockReturnValue({ find });

    await expect(service.findRecent(500)).resolves.toEqual([
      expect.objectContaining({
        serialNumber: '01AB',
        commonName: 'petrov',
        active: false,
      }),
    ]);
    expect(find).toHaveBeenCalledWith({
      order: { revokedAt: 'DESC' },
      take: 200,
    });
  });
});
