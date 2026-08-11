import { NotFoundException } from '@nestjs/common';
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

  it('lists issued client certificates without requiring uploaded files', async () => {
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

    const certificates = await service.findKnownCertificates();

    expect(certificates).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          commonName: 'admin1',
          status: 'ACTIVE',
        }),
        expect.objectContaining({
          commonName: 'ivanov',
          status: 'ACTIVE',
        }),
        expect.objectContaining({
          commonName: 'petrov',
          status: 'ACTIVE',
        }),
      ]),
    );
    expect(find).toHaveBeenCalledWith();
  });

  it('rejects revocation of an unknown serial number', async () => {
    await expect(
      service.revoke('DEADBEEF', {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          groups: ['admins'],
          role: 'user',
          canManageSystem: true,
        },
      }),
    ).rejects.toBeInstanceOf(NotFoundException);
    expect(dataSource.transaction).not.toHaveBeenCalled();
  });
});
