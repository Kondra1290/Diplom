import { ConflictException } from '@nestjs/common';

import { TrustedDeviceEnrollment } from './trusted-device-enrollment.entity';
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
      decidedAt: status === 'PENDING' ? null : new Date(),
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
    const previousEnrollment = {
      id: '550e8400-e29b-41d4-a716-446655440001',
      status: 'READY',
      completedAt: null,
      runSecretHash: null,
      reportSecretHash: null,
      failureMessage: null,
    } as TrustedDeviceEnrollment;
    const enrollmentQuery = {
      where: jest.fn().mockReturnThis(),
      setLock: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(previousEnrollment),
    };
    const transactionEnrollmentRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(enrollmentQuery),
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
      getRepository: jest
        .fn()
        .mockImplementation((entity: unknown) =>
          entity === TrustedDeviceEnrollment
            ? transactionEnrollmentRepository
            : transactionRepository,
        ),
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
      previousEnrollment,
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

  it('creates a ticket that expires five minutes after approval', async () => {
    const { service, request, enrollments, packages } =
      createService('APPROVED');
    await expect(
      service.issuePackage(request.id, administrator),
    ).resolves.toEqual(
      expect.objectContaining({ filename: 'trusted-workstation.zip' }),
    );
    expect(enrollments.create).toHaveBeenCalledTimes(1);
    expect(enrollments.create).toHaveBeenCalledWith(
      expect.objectContaining({
        expiresAt: new Date(request.decidedAt!.getTime() + 5 * 60_000),
      }),
      administrator,
      expect.anything(),
    );
    expect(packages.create).toHaveBeenCalledTimes(1);
    expect(request.status).toBe('PACKAGE_ISSUED');
    expect(request.packageSha256).toBe('A'.repeat(64));
  });

  it('reissues a fresh package within five minutes of the first issue', async () => {
    const { service, request, enrollments } = createService('FAILED');
    const firstIssuedAt = new Date(Date.now() - 4 * 60_000);
    request.decidedAt = firstIssuedAt;
    request.packageIssuedAt = firstIssuedAt;
    request.completedAt = new Date();
    request.failureMessage = 'Previous package failed';

    await expect(
      service.issuePackage(request.id, administrator),
    ).resolves.toEqual(
      expect.objectContaining({ filename: 'trusted-workstation.zip' }),
    );

    expect(enrollments.create).toHaveBeenCalledTimes(1);
    expect(request.status).toBe('PACKAGE_ISSUED');
    expect(request.packageIssuedAt).toBe(firstIssuedAt);
    expect(request.completedAt).toBeNull();
    expect(request.failureMessage).toBeNull();
  });

  it('replaces an unstarted issued package within five minutes', async () => {
    const { service, request, enrollments, previousEnrollment } =
      createService('PACKAGE_ISSUED');
    const firstIssuedAt = new Date(Date.now() - 60_000);
    request.decidedAt = firstIssuedAt;
    request.packageIssuedAt = firstIssuedAt;
    request.enrollmentId = previousEnrollment.id;

    await expect(
      service.issuePackage(request.id, administrator),
    ).resolves.toEqual(
      expect.objectContaining({ filename: 'trusted-workstation.zip' }),
    );

    expect(enrollments.create).toHaveBeenCalledTimes(1);
    expect(previousEnrollment.status).toBe('EXPIRED');
    expect(previousEnrollment.failureMessage).toContain('повторно скачанным');
    expect(request.packageIssuedAt).toBe(firstIssuedAt);
  });

  it.each(['APPROVED', 'PACKAGE_ISSUED', 'FAILED'] as const)(
    'rejects registration after five minutes from approval for %s',
    async (status) => {
      const { service, request, enrollments } = createService(status);
      request.decidedAt = new Date(Date.now() - 5 * 60_000 - 1);
      request.packageIssuedAt = request.decidedAt;
      if (status === 'PACKAGE_ISSUED') {
        request.enrollmentId = '550e8400-e29b-41d4-a716-446655440001';
      }

      await expect(
        service.issuePackage(request.id, administrator),
      ).rejects.toThrow('Пятиминутный срок регистрации после согласования');
      expect(enrollments.create).not.toHaveBeenCalled();
    },
  );
});
