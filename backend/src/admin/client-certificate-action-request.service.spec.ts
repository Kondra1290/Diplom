import { ConflictException } from '@nestjs/common';

import { AuditService } from '../audit/audit.service';
import { ClientCertificateActionRequest } from './client-certificate-action-request.entity';
import { ClientCertificateActionRequestService } from './client-certificate-action-request.service';
import { DemoCertificateAdministrationService } from './certificate-administration.service';

describe('ClientCertificateActionRequestService', () => {
  const actor = {
    username: 'admin1',
    displayName: 'Administrator',
    groups: ['admins'],
    role: 'user' as const,
    canManageSystem: true,
    canApproveAccess: false,
  };
  const approver = {
    username: 'approver1',
    displayName: 'Approver',
    groups: ['approvers'],
    role: 'user' as const,
    canManageSystem: false,
    canApproveAccess: true,
  };
  const certificates = {
    findKnownDemoCertificates: jest.fn(),
    revoke: jest.fn(),
    suspend: jest.fn(),
    restore: jest.fn(),
  };
  const auditService = { record: jest.fn() };
  const repository = {
    find: jest.fn(),
    existsBy: jest.fn(),
    create: jest.fn((value) => value),
    save: jest.fn(),
    createQueryBuilder: jest.fn(),
  };
  const manager = {
    getRepository: jest.fn(() => repository),
  };
  const dataSource = {
    transaction: jest.fn((callback) => callback(manager)),
  };
  const service = new ClientCertificateActionRequestService(
    repository as never,
    dataSource as never,
    certificates as unknown as DemoCertificateAdministrationService,
    auditService as unknown as AuditService,
  );

  beforeEach(() => {
    jest.clearAllMocks();
    manager.getRepository.mockReturnValue(repository);
    dataSource.transaction.mockImplementation((callback) => callback(manager));
    certificates.findKnownDemoCertificates.mockResolvedValue([
      {
        serialNumber: 'CERT02',
        commonName: 'admin2',
        status: 'ACTIVE',
      },
    ]);
    repository.existsBy.mockResolvedValue(false);
    repository.save.mockImplementation(async (value) => ({
      id: value.id ?? 'b51a3358-7e17-4517-a0ed-4760c8868aa1',
      ...value,
    }));
    auditService.record.mockResolvedValue(undefined);
    certificates.revoke.mockResolvedValue({ status: 'REVOKED' });
    certificates.restore.mockResolvedValue({ status: 'ACTIVE' });
  });

  it('creates a pending request without revoking the certificate', async () => {
    await expect(
      service.request('CERT02', 'REVOKE', {
        actor,
        ipAddress: '127.0.0.1',
      }),
    ).resolves.toEqual(
      expect.objectContaining({
        certificateSerial: 'CERT02',
        ownerUsername: 'admin2',
        status: 'PENDING',
      }),
    );
    expect(certificates.revoke).not.toHaveBeenCalled();
  });

  it('executes revocation only after an independent approval', async () => {
    const request = {
      id: 'b51a3358-7e17-4517-a0ed-4760c8868aa1',
      certificateSerial: 'CERT02',
      ownerUsername: 'admin2',
      action: 'REVOKE' as const,
      status: 'PENDING' as const,
      requestedBy: 'admin1',
      requestedAt: new Date(),
      decidedBy: null,
      decidedAt: null,
      decisionComment: null,
    };
    repository.createQueryBuilder.mockReturnValue({
      where: jest.fn().mockReturnThis(),
      setLock: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(request),
    });

    await expect(
      service.decide(request.id, 'APPROVED', 'Подтверждено', {
        actor: approver,
        ipAddress: '127.0.0.1',
      }),
    ).resolves.toEqual(expect.objectContaining({ status: 'APPROVED' }));
    expect(certificates.revoke).toHaveBeenCalledWith('CERT02', {
      actor: approver,
      ipAddress: '127.0.0.1',
    });
  });

  it('restores a suspended certificate only after an independent approval', async () => {
    certificates.findKnownDemoCertificates.mockResolvedValueOnce([
      {
        serialNumber: 'CERT02',
        commonName: 'admin2',
        status: 'SUSPENDED',
      },
    ]);

    await expect(
      service.request('CERT02', 'RESTORE', {
        actor,
        ipAddress: '127.0.0.1',
      }),
    ).resolves.toEqual(
      expect.objectContaining({ action: 'RESTORE', status: 'PENDING' }),
    );
    expect(certificates.restore).not.toHaveBeenCalled();

    const request = {
      id: 'd8105c65-b2d1-443c-86a7-ad3ef761201a',
      certificateSerial: 'CERT02',
      ownerUsername: 'admin2',
      action: 'RESTORE' as const,
      status: 'PENDING' as const,
      requestedBy: 'admin1',
      requestedAt: new Date(),
      decidedBy: null,
      decidedAt: null,
      decisionComment: null,
    };
    repository.createQueryBuilder.mockReturnValue({
      where: jest.fn().mockReturnThis(),
      setLock: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(request),
    });

    await service.decide(request.id, 'APPROVED', undefined, {
      actor: approver,
      ipAddress: '127.0.0.1',
    });

    expect(certificates.restore).toHaveBeenCalledWith('CERT02', {
      actor: approver,
      ipAddress: '127.0.0.1',
    });
  });

  it('rejects approval by the request creator', async () => {
    repository.createQueryBuilder.mockReturnValue({
      where: jest.fn().mockReturnThis(),
      setLock: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue({
        id: 'b51a3358-7e17-4517-a0ed-4760c8868aa1',
        certificateSerial: 'CERT02',
        ownerUsername: 'admin2',
        action: 'REVOKE',
        status: 'PENDING',
        requestedBy: 'admin1',
      } satisfies Partial<ClientCertificateActionRequest>),
    });

    await expect(
      service.decide(
        'b51a3358-7e17-4517-a0ed-4760c8868aa1',
        'APPROVED',
        undefined,
        { actor, ipAddress: '127.0.0.1' },
      ),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(certificates.revoke).not.toHaveBeenCalled();
  });
});
