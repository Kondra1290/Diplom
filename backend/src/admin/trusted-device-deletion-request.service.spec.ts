import { ConflictException } from '@nestjs/common';

import { TrustedDeviceDeletionRequest } from './trusted-device-deletion-request.entity';
import { TrustedDeviceDeletionRequestService } from './trusted-device-deletion-request.service';
import { TrustedDevice } from './trusted-device.entity';

describe('TrustedDeviceDeletionRequestService', () => {
  const administrator = {
    actor: {
      username: 'admin1',
      displayName: 'Administrator',
      groups: ['admins'],
      role: 'user' as const,
      canManageSystem: true,
    },
    ipAddress: '127.0.0.1',
  };
  const approver = {
    actor: {
      username: 'approver1',
      displayName: 'Approver',
      groups: ['approvers'],
      role: 'approver' as const,
      canManageSystem: false,
    },
    ipAddress: '127.0.0.2',
  };
  const device = {
    id: '550e8400-e29b-41d4-a716-446655440000',
    name: 'WINDOWS-VM',
    status: 'ACTIVE',
    proofChallengeHash: null,
    proofExpiresAt: null,
    revokedAt: null,
    deletedAt: null,
  } as TrustedDevice;

  function createService(requestedBy = 'admin1') {
    const pendingRequest = {
      id: '75965f70-b4ee-4596-b4a5-79f631d49d47',
      deviceId: device.id,
      device: { ...device },
      status: 'PENDING',
      requestedBy,
      requestedAt: new Date(),
      decidedBy: null,
      decidedAt: null,
      decisionComment: null,
    } as TrustedDeviceDeletionRequest;
    const requests = {
      find: jest.fn().mockResolvedValue([]),
      existsBy: jest.fn().mockResolvedValue(false),
    };
    const devices = {
      findOneBy: jest.fn().mockResolvedValue({ ...device }),
    };
    const requestQuery = {
      innerJoinAndSelect: jest.fn(),
      where: jest.fn(),
      setLock: jest.fn(),
      getOne: jest.fn().mockResolvedValue(pendingRequest),
    };
    requestQuery.innerJoinAndSelect.mockReturnValue(requestQuery);
    requestQuery.where.mockReturnValue(requestQuery);
    requestQuery.setLock.mockReturnValue(requestQuery);
    const deviceQuery = {
      where: jest.fn(),
      setLock: jest.fn(),
      getOne: jest.fn().mockResolvedValue({ ...device }),
    };
    deviceQuery.where.mockReturnValue(deviceQuery);
    deviceQuery.setLock.mockReturnValue(deviceQuery);
    const requestRepository = {
      create: jest.fn().mockImplementation((value: object) => value),
      save: jest.fn().mockImplementation((value: object) =>
        Promise.resolve({
          id: pendingRequest.id,
          requestedAt: pendingRequest.requestedAt,
          ...value,
        }),
      ),
      createQueryBuilder: jest.fn().mockReturnValue(requestQuery),
    };
    const deviceRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(deviceQuery),
      save: jest.fn().mockImplementation((value: object) => value),
    };
    const manager = {
      getRepository: jest.fn((entity: unknown) =>
        entity === TrustedDevice ? deviceRepository : requestRepository,
      ),
      query: jest.fn().mockResolvedValue(undefined),
    };
    const dataSource = {
      transaction: jest.fn(
        (callback: (value: typeof manager) => Promise<unknown>) =>
          callback(manager),
      ),
    };
    const auditService = { record: jest.fn().mockResolvedValue(undefined) };
    const service = new TrustedDeviceDeletionRequestService(
      requests as never,
      devices as never,
      dataSource as never,
      auditService as never,
    );
    return {
      service,
      requests,
      requestRepository,
      deviceRepository,
      manager,
      auditService,
    };
  }

  it('creates a pending deletion request without changing the device', async () => {
    const { service, requestRepository, deviceRepository, auditService } =
      createService();

    await expect(service.request(device.id, administrator)).resolves.toEqual(
      expect.objectContaining({ status: 'PENDING', deviceId: device.id }),
    );

    expect(deviceRepository.save).not.toHaveBeenCalled();
    expect(requestRepository.save).toHaveBeenCalled();
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'TRUSTED_DEVICE_DELETION_REQUESTED',
      }),
      expect.anything(),
    );
  });

  it('soft-deletes the device and invalidates its sessions only after approval', async () => {
    const { service, deviceRepository, manager, auditService } =
      createService();

    await expect(
      service.decide(
        '75965f70-b4ee-4596-b4a5-79f631d49d47',
        'APPROVED',
        undefined,
        approver,
      ),
    ).resolves.toEqual(expect.objectContaining({ status: 'APPROVED' }));

    expect(deviceRepository.save).toHaveBeenCalledWith(
      expect.objectContaining({
        status: 'DELETED',
      }),
    );
    expect(manager.query).toHaveBeenCalledTimes(4);
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'TRUSTED_DEVICE_DELETION_APPROVED',
        actorUsername: 'approver1',
      }),
      expect.anything(),
    );
  });

  it('does not allow the requester to approve their own request', async () => {
    const { service, deviceRepository } = createService('approver1');

    await expect(
      service.decide(
        '75965f70-b4ee-4596-b4a5-79f631d49d47',
        'APPROVED',
        undefined,
        approver,
      ),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(deviceRepository.save).not.toHaveBeenCalled();
  });

  it('allows only the requesting administrator to cancel a pending request', async () => {
    const owner = createService();
    await expect(
      owner.service.cancel(
        '75965f70-b4ee-4596-b4a5-79f631d49d47',
        administrator,
      ),
    ).resolves.toEqual(expect.objectContaining({ status: 'CANCELLED' }));

    const other = createService('admin2');
    await expect(
      other.service.cancel(
        '75965f70-b4ee-4596-b4a5-79f631d49d47',
        administrator,
      ),
    ).rejects.toBeInstanceOf(ConflictException);
  });
});
