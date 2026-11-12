import { TokenEnrollmentService } from './token-enrollment.service';

describe('TokenEnrollmentService exclusive authentication binding', () => {
  function createService(options?: {
    softwareCertificateBound?: boolean;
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
      findOneBy: jest.fn(),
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
          .mockResolvedValue(options?.softwareCertificateBound ?? false),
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

  it('allows a token request to be prepared while a software certificate remains bound', async () => {
    const { service, requests } = createService({
      softwareCertificateBound: true,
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
      softwareCertificateBound: true,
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

  it('rejects hardware-token activation while a software certificate is bound', async () => {
    const { service } = createService({
      softwareCertificateBound: true,
    });
    const internalService = service as unknown as {
      assertHardwareAuthenticationCanBeAssigned(
        username: string,
      ): Promise<void>;
    };

    await expect(
      internalService.assertHardwareAuthenticationCanBeAssigned('ivanov'),
    ).rejects.toThrow('Для пользователя уже действует программный сертификат');
  });

  it('starts a three-minute first-use window when the approver accepts the request', async () => {
    const { service, requests } = createService();
    const decidedAt = Date.now();
    const row = {
      id: 'request-1',
      username: 'ivanov',
      operation: 'NEW',
      status: 'PENDING_APPROVAL',
      requestedBy: 'admin1',
      requestedAt: new Date(),
      expiresAt: new Date(Date.now() + 86_400_000),
      requestedValidityDays: 365,
      decidedBy: null,
      decidedAt: null,
      activationExpiresAt: null,
      decisionComment: null,
      token: null,
    };
    requests.findOneBy.mockResolvedValue(row);
    requests.save.mockImplementation((value: object) => Promise.resolve(value));

    const result = await service.decide(row.id, 'APPROVED', {
      username: 'approver1',
      displayName: 'Approver',
      groups: ['approvers'],
      role: 'approver',
      canManageSystem: false,
      canApproveAccess: true,
    });

    expect(result.status).toBe('APPROVED');
    expect(row.activationExpiresAt).toBeInstanceOf(Date);
    expect(
      row.activationExpiresAt!.getTime() - decidedAt,
    ).toBeGreaterThanOrEqual(179_000);
    expect(row.activationExpiresAt!.getTime() - decidedAt).toBeLessThanOrEqual(
      181_000,
    );
  });
});
