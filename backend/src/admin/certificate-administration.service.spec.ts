import { ConflictException, NotFoundException } from '@nestjs/common';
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
    expect(certificates).not.toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          commonName: 'password-manager-backend-opa',
        }),
        expect.objectContaining({
          commonName: 'password-manager-backend-postgres',
        }),
        expect.objectContaining({
          commonName: 'pam-enrollment-station-01',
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

  it('does not restore an irreversibly revoked certificate', async () => {
    const find = jest.fn().mockResolvedValue([]);
    dataSource.getRepository.mockReturnValue({ find });
    const known = await service.findKnownCertificates();
    const petrov = known.find(
      (certificate) => certificate.commonName === 'petrov',
    );
    expect(petrov).toBeDefined();

    const repository = {
      findOneBy: jest.fn().mockResolvedValue({
        serialNumber: petrov!.serialNumber,
        commonName: 'petrov',
        active: true,
        lifecycleStatus: 'REVOKED',
      }),
    };
    dataSource.transaction.mockImplementation(
      (
        operation: (manager: {
          getRepository: () => typeof repository;
        }) => Promise<unknown>,
      ) => operation({ getRepository: () => repository }),
    );

    await expect(
      service.restore(petrov!.serialNumber, {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          groups: ['admins'],
          role: 'user',
          canManageSystem: true,
        },
      }),
    ).rejects.toBeInstanceOf(ConflictException);
  });

  it('temporarily suspends an active certificate', async () => {
    const find = jest.fn().mockResolvedValue([]);
    dataSource.getRepository.mockReturnValue({ find });
    const known = await service.findKnownCertificates();
    const petrov = known.find(
      (certificate) => certificate.commonName === 'petrov',
    );
    expect(petrov).toBeDefined();

    const repository = {
      findOneBy: jest.fn().mockResolvedValue(undefined),
      create: jest.fn((value: Record<string, unknown>) => value),
      save: jest.fn(
        (value: Record<string, unknown>): Promise<Record<string, unknown>> =>
          Promise.resolve(value),
      ),
    };
    dataSource.transaction.mockImplementation(
      (
        operation: (manager: {
          getRepository: () => typeof repository;
        }) => Promise<unknown>,
      ) => operation({ getRepository: () => repository }),
    );

    await expect(
      service.suspend(petrov!.serialNumber, {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          groups: ['admins'],
          role: 'user',
          canManageSystem: true,
        },
      }),
    ).resolves.toEqual(expect.objectContaining({ status: 'SUSPENDED' }));
    expect(repository.save).toHaveBeenCalledWith(
      expect.objectContaining({
        lifecycleStatus: 'SUSPENDED',
        active: true,
      }),
    );
  });
});
