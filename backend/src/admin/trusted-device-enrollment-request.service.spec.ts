import { ConflictException } from '@nestjs/common';

import { TrustedDeviceEnrollmentRequest } from './trusted-device-enrollment-request.entity';
import { TrustedDeviceEnrollmentRequestService } from './trusted-device-enrollment-request.service';

describe('TrustedDeviceEnrollmentRequestService', () => {
  const administrator = {
    actor: {
      username: 'admin1',
      displayName: 'Administrator',
      groups: ['admins'],
      role: 'user' as const,
      canManageSystem: true,
    },
    ipAddress: '192.0.2.10',
  };
  const approver = {
    actor: {
      username: 'approver1',
      displayName: 'Approver',
      groups: ['approvers'],
      role: 'approver' as const,
      canManageSystem: false,
    },
    ipAddress: '192.0.2.20',
  };

  function createService(
    status: TrustedDeviceEnrollmentRequest['status'] = 'PENDING',
    requestedBy = 'admin1',
  ) {
    const request = {
      id: '550e8400-e29b-41d4-a716-446655440000',
      deviceName: 'NEW-WINDOWS-VM',
      platform: 'WINDOWS',
      validityDays: 365,
      justification: 'Рабочая станция администратора',
      inventoryNumber: 'INV-42',
      status,
      requestedBy,
      requestedAt: new Date(),
      decidedBy: null,
      decidedAt: null,
      decisionComment: null,
      enrollmentId: null,
      enrollment: null,
      packageIssuedAt: null,
      packageSha256: null,
      completedAt: null,
      failureMessage: null,
    } as TrustedDeviceEnrollmentRequest;
    const query = {
      where: jest.fn().mockReturnThis(),
      setLock: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(request),
    };
    const transactionRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(query),
      save: jest
        .fn()
        .mockImplementation((value: object) => Promise.resolve(value)),
    };
    const requests = {
      create: jest.fn().mockImplementation((value: object) => value),
      save: jest.fn().mockImplementation((value: object) =>
        Promise.resolve({
          id: request.id,
          requestedAt: request.requestedAt,
          ...value,
        }),
      ),
      find: jest.fn().mockResolvedValue([]),
    };
    const manager = {
      getRepository: jest.fn().mockReturnValue(transactionRepository),
      query: jest.fn().mockResolvedValue(undefined),
    };
    const dataSource = {
      transaction: jest.fn(
        (callback: (value: typeof manager) => Promise<unknown>) =>
          callback(manager),
      ),
    };
    const enrollments = {
      create: jest.fn().mockResolvedValue({
        enrollmentId: '550e8400-e29b-41d4-a716-446655440001',
        enrollmentSecret: 'A'.repeat(43),
        deviceId: '550e8400-e29b-41d4-a716-446655440002',
        deviceName: request.deviceName,
        validityDays: 365,
        expiresAt: new Date(Date.now() + 900_000),
        agentApiUrl: 'https://pam.example:3443',
        deviceMtlsUrl: 'https://pam.example:3445/device-auth/start',
        serverCaBase64: 'QQ==',
      }),
    };
    const packages = {
      create: jest.fn().mockReturnValue({
        buffer: Buffer.from('zip'),
        sha256: 'A'.repeat(64),
        filename: 'trusted-workstation.zip',
      }),
    };
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    return {
      service: new TrustedDeviceEnrollmentRequestService(
        requests as never,
        dataSource as never,
        enrollments as never,
        packages as never,
        audit as never,
      ),
      request,
      transactionRepository,
      enrollments,
      packages,
      audit,
    };
  }

  it('creates a pending request without issuing a technical ticket', async () => {
    const { service, enrollments, audit } = createService();
    await expect(
      service.create(
        {
          name: 'NEW-WINDOWS-VM',
          platform: 'WINDOWS',
          validityDays: 365,
          justification: 'Рабочая станция администратора',
          inventoryNumber: 'INV-42',
        },
        administrator,
      ),
    ).resolves.toEqual(expect.objectContaining({ status: 'PENDING' }));
    expect(enrollments.create).not.toHaveBeenCalled();
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'TRUSTED_DEVICE_ENROLLMENT_REQUESTED',
      }),
    );
  });

  it('allows an independent approver and rejects self-approval', async () => {
    const independent = createService();
    await expect(
      independent.service.decide(
        independent.request.id,
        'APPROVED',
        '',
        approver,
      ),
    ).resolves.toEqual(expect.objectContaining({ status: 'APPROVED' }));

    const own = createService('PENDING', 'approver1');
    await expect(
      own.service.decide(own.request.id, 'APPROVED', '', approver),
    ).rejects.toBeInstanceOf(ConflictException);
  });

  it('allows only the creator to cancel a pending request', async () => {
    const own = createService();
    await expect(
      own.service.cancel(own.request.id, administrator),
    ).resolves.toEqual(expect.objectContaining({ status: 'CANCELLED' }));

    const other = createService('PENDING', 'admin2');
    await expect(
      other.service.cancel(other.request.id, administrator),
    ).rejects.toBeInstanceOf(ConflictException);
  });

  it('creates a 15-minute ticket only when the approved creator downloads a package', async () => {
    const { service, request, enrollments, packages } =
      createService('APPROVED');
    await expect(
      service.issuePackage(request.id, administrator),
    ).resolves.toEqual(
      expect.objectContaining({ filename: 'trusted-workstation.zip' }),
    );
    expect(enrollments.create).toHaveBeenCalledTimes(1);
    expect(packages.create).toHaveBeenCalledTimes(1);
    expect(request.status).toBe('PACKAGE_ISSUED');
    expect(request.packageSha256).toBe('A'.repeat(64));
  });

  it.each(['FAILED', 'EXPIRED'] as const)(
    'reissues a fresh package after %s without a second approval',
    async (status) => {
      const { service, request, enrollments } = createService(status);
      request.completedAt = new Date();
      request.failureMessage = 'Previous package failed';

      await expect(
        service.issuePackage(request.id, administrator),
      ).resolves.toEqual(
        expect.objectContaining({ filename: 'trusted-workstation.zip' }),
      );

      expect(enrollments.create).toHaveBeenCalledTimes(1);
      expect(request.status).toBe('PACKAGE_ISSUED');
      expect(request.completedAt).toBeNull();
      expect(request.failureMessage).toBeNull();
    },
  );
});
