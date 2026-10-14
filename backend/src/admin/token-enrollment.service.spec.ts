import { TokenEnrollmentService } from './token-enrollment.service';

describe('TokenEnrollmentService exclusive authentication binding', () => {
  function createService(options?: {
    demoCertificateBound?: boolean;
    hardwareTokenBound?: boolean;
  }) {
    const queryBuilder = {
      update: jest.fn(),
      set: jest.fn(),
      where: jest.fn(),
      andWhere: jest.fn(),
      execute: jest.fn().mockResolvedValue({ affected: 0 }),
    };
    queryBuilder.update.mockReturnValue(queryBuilder);
    queryBuilder.set.mockReturnValue(queryBuilder);
    queryBuilder.where.mockReturnValue(queryBuilder);
    queryBuilder.andWhere.mockReturnValue(queryBuilder);
    const requests = {
      exists: jest.fn().mockResolvedValue(false),
      save: jest.fn(),
      update: jest.fn().mockResolvedValue({ affected: 0 }),
      find: jest.fn().mockResolvedValue([]),
      createQueryBuilder: jest.fn().mockReturnValue(queryBuilder),
    };
    const tokens = {
      exists: jest.fn().mockResolvedValue(options?.hardwareTokenBound ?? false),
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue({ username: 'ivanov' }),
    };
    const auditService = { record: jest.fn().mockResolvedValue(undefined) };
    const service = new TokenEnrollmentService(
      requests as never,
      tokens as never,
      {} as never,
      ldapService as never,
      auditService as never,
      {} as never,
      {} as never,
      {
        hasBoundCertificateForUser: jest
          .fn()
          .mockResolvedValue(options?.demoCertificateBound ?? false),
      } as never,
    );
    return { service, requests, tokens };
  }

  const context = {
    actor: {
      username: 'admin1',
      displayName: 'Admin User',
      groups: ['admins'],
      role: 'user' as const,
      canManageSystem: true,
    },
  };

  it('allows a new token request while a demo certificate remains bound', async () => {
    const { service, requests } = createService({
      demoCertificateBound: true,
    });
    requests.save.mockImplementation((value: object) =>
      Promise.resolve({
        id: 'request-1',
        requestedAt: new Date(),
        ...value,
      }),
    );

    await expect(
      service.createRequest(
        { username: 'ivanov', operation: 'NEW', validityDays: 365 },
        context,
      ),
    ).resolves.toEqual(expect.objectContaining({ username: 'ivanov' }));
    expect(requests.save).toHaveBeenCalled();
  });

  it('keeps an existing hardware binding authoritative during replacement', async () => {
    const { service, requests } = createService({
      demoCertificateBound: true,
      hardwareTokenBound: true,
    });
    requests.save.mockImplementation((value: object) =>
      Promise.resolve({
        id: 'request-1',
        requestedAt: new Date(),
        ...value,
      }),
    );

    await expect(
      service.createRequest(
        { username: 'ivanov', operation: 'REPLACE', validityDays: 365 },
        context,
      ),
    ).resolves.toEqual(expect.objectContaining({ username: 'ivanov' }));
  });
});
