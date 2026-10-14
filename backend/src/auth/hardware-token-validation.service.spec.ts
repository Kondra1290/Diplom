import { UnauthorizedException } from '@nestjs/common';

import { HardwareTokenValidationService } from './hardware-token-validation.service';

describe('HardwareTokenValidationService', () => {
  const activeToken = {
    id: 'token-1',
    ownerUsername: 'ivanov',
    certificateSerial: 'AA01',
    certificateNotAfter: new Date(Date.now() + 60_000),
    status: 'ACTIVE',
  };

  function createService(token: object | null) {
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
    const managerRepository = {
      update: jest.fn().mockResolvedValue({ affected: 1 }),
    };
    const manager = {
      getRepository: jest.fn().mockReturnValue(managerRepository),
      query: jest.fn().mockResolvedValue(undefined),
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
      service.validateAndActivateFirstUse('petrov', 'AA:02'),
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
      service.validateAndActivateFirstUse('ivanov', 'AA:01'),
    ).resolves.toBe(true);
    await expect(
      service.validateAndActivateFirstUse('petrov', 'AA:01'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
  });

  it.each(['SUSPENDED', 'UNBOUND', 'REVOKED', 'REPLACED'])(
    'fails closed for a token in %s state',
    async (status) => {
      const { service } = createService({ ...activeToken, status });
      await expect(
        service.validateAndActivateFirstUse('ivanov', 'AA01'),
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
      service.validateAndActivateFirstUse('ivanov', 'AA01', '127.0.0.1'),
    ).resolves.toBe(true);
    expect(managerRepository.update).toHaveBeenCalledWith(
      { id: 'token-1', status: 'FIRST_USE_PENDING' },
      expect.objectContaining({ status: 'ACTIVE' }),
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

  it('rejects an expired hardware certificate', async () => {
    const { service } = createService({
      ...activeToken,
      certificateNotAfter: new Date(Date.now() - 1),
    });
    await expect(
      service.validateAndActivateFirstUse('ivanov', 'AA01'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
  });
});
