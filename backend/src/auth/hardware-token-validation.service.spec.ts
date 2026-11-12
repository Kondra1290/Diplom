import { UnauthorizedException } from '@nestjs/common';

import { HardwareTokenValidationService } from './hardware-token-validation.service';

describe('HardwareTokenValidationService', () => {
  const activeToken = {
    id: 'token-1',
    ownerUsername: 'ivanov',
    certificateSerial: 'AA01',
    certificateFingerprint: '1122AABB',
    certificateNotAfter: new Date(Date.now() + 60_000),
    status: 'ACTIVE',
  };

  function createService(
    token: object | null,
    activationExpiresAt = new Date(Date.now() + 60_000),
  ) {
    const repository = {
      findOneBy: jest.fn().mockResolvedValue(token),
      exists: jest.fn().mockResolvedValue(Boolean(token)),
      find: jest.fn().mockResolvedValue(
        token
          ? [
              {
                certificateSerial: (token as typeof activeToken)
                  .certificateSerial,
              },
            ]
          : [],
      ),
    };
    const tokenQueryBuilder = {
      where: jest.fn(),
      setLock: jest.fn(),
      getOne: jest.fn().mockResolvedValue(token),
    };
    tokenQueryBuilder.where.mockReturnValue(tokenQueryBuilder);
    tokenQueryBuilder.setLock.mockReturnValue(tokenQueryBuilder);
    const managerRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(tokenQueryBuilder),
      save: jest.fn().mockImplementation((value) => Promise.resolve(value)),
    };
    const manager = {
      getRepository: jest.fn().mockReturnValue(managerRepository),
      query: jest.fn().mockImplementation((sql: string) =>
        Promise.resolve(
          sql.includes('SELECT id, activation_expires_at')
            ? [
                {
                  id: 'enrollment-1',
                  activation_expires_at: activationExpiresAt,
                },
              ]
            : [],
        ),
      ),
    };
    const dataSource = {
      transaction: jest.fn(
        (callback: (value: typeof manager) => Promise<unknown>) =>
          callback(manager),
      ),
    };
    const auditService = { record: jest.fn().mockResolvedValue(undefined) };
    const service = new HardwareTokenValidationService(
      repository as never,
      dataSource as never,
      auditService as never,
    );
    return { service, repository, managerRepository, manager, auditService };
  }

  it('returns false for an explicit software-certificate demo identity', async () => {
    const { service } = createService(null);
    await expect(
      service.validateAndActivateFirstUse('petrov', 'AA:02', ''),
    ).resolves.toBe(false);
  });

  it('exposes only registered hardware certificate serials for classification', async () => {
    const { service } = createService(activeToken);

    await expect(service.listRegisteredCertificateSerials()).resolves.toEqual([
      'AA01',
    ]);
  });

  it('detects certificate and owner bindings independently', async () => {
    const { service } = createService(activeToken);

    await expect(service.isRegisteredCertificate('AA:01')).resolves.toBe(true);
    await expect(service.hasBoundTokenForOwner('IVANOV')).resolves.toBe(true);
  });

  it('accepts an active token only for its registered owner', async () => {
    const { service } = createService(activeToken);
    await expect(
      service.validateAndActivateFirstUse('ivanov', 'AA:01', '11:22:AA:BB'),
    ).resolves.toBe(true);
    await expect(
      service.validateAndActivateFirstUse('petrov', 'AA:01', '1122AABB'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
  });

  it.each(['SUSPENDED', 'UNBOUND', 'REVOKED', 'REPLACED'])(
    'fails closed for a token in %s state',
    async (status) => {
      const { service } = createService({ ...activeToken, status });
      await expect(
        service.validateAndActivateFirstUse('ivanov', 'AA01', '1122AABB'),
      ).rejects.toBeInstanceOf(UnauthorizedException);
    },
  );

  it('atomically activates FIRST_USE_PENDING on its first mTLS use', async () => {
    const { service, managerRepository, manager, auditService } = createService(
      {
        ...activeToken,
        status: 'FIRST_USE_PENDING',
      },
    );

    await expect(
      service.validateAndActivateFirstUse(
        'ivanov',
        'AA01',
        '1122AABB',
        '127.0.0.1',
      ),
    ).resolves.toBe(true);
    expect(managerRepository.save).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'token-1', status: 'ACTIVE' }),
    );
    expect(manager.query).toHaveBeenCalled();
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'HARDWARE_TOKEN_FIRST_USE_ACTIVATED',
        actorUsername: 'ivanov',
      }),
      manager,
    );
  });

  it('revokes FIRST_USE_PENDING when the three-minute activation window expired', async () => {
    const { service, managerRepository, auditService } = createService(
      { ...activeToken, status: 'FIRST_USE_PENDING' },
      new Date(Date.now() - 1),
    );

    await expect(
      service.validateAndActivateFirstUse('ivanov', 'AA01', '1122AABB'),
    ).rejects.toThrow('Срок активации аппаратного токена истёк');
    expect(managerRepository.save).toHaveBeenCalledWith(
      expect.objectContaining({ status: 'REVOKED' }),
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'TOKEN_ENROLLMENT_ACTIVATION_EXPIRED',
      }),
      expect.anything(),
    );
  });

  it('rejects an expired hardware certificate', async () => {
    const { service } = createService({
      ...activeToken,
      certificateNotAfter: new Date(Date.now() - 1),
    });
    await expect(
      service.validateAndActivateFirstUse('ivanov', 'AA01', '1122AABB'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
  });

  it('rejects another certificate with the same serial and owner', async () => {
    const { service } = createService(activeToken);

    await expect(
      service.validateAndActivateFirstUse('ivanov', 'AA01', 'DEADBEEF'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
  });
});
