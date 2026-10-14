import { ConflictException, NotFoundException } from '@nestjs/common';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';

import { HardwareToken } from '../auth/hardware-token.entity';
import { TokenEnrollmentRequest } from './token-enrollment.entity';
import { TokenEnrollmentService } from './token-enrollment.service';

describe('TokenEnrollmentService test-only rebinding', () => {
  const originalEnvironment = {
    nodeEnv: process.env.NODE_ENV,
    localDevelopmentMode: process.env.PAM_LOCAL_DEVELOPMENT_MODE,
    enabled: process.env.HARDWARE_TOKEN_REBIND_TEST_ENABLED,
    required: process.env.ADMIN_HARDWARE_CERTIFICATE_REQUIRED,
    username: process.env.ADMIN_HARDWARE_USERNAME,
    serials: process.env.ADMIN_HARDWARE_CERTIFICATE_SERIALS,
  };

  beforeEach(() => {
    process.env.NODE_ENV = 'test';
    process.env.PAM_LOCAL_DEVELOPMENT_MODE = 'true';
    process.env.HARDWARE_TOKEN_REBIND_TEST_ENABLED = 'true';
    process.env.ADMIN_HARDWARE_CERTIFICATE_REQUIRED = 'true';
    process.env.ADMIN_HARDWARE_USERNAME = 'admin1';
    process.env.ADMIN_HARDWARE_CERTIFICATE_SERIALS = 'AA01';
  });

  afterAll(() => {
    restoreEnvironment('NODE_ENV', originalEnvironment.nodeEnv);
    restoreEnvironment(
      'PAM_LOCAL_DEVELOPMENT_MODE',
      originalEnvironment.localDevelopmentMode,
    );
    restoreEnvironment(
      'HARDWARE_TOKEN_REBIND_TEST_ENABLED',
      originalEnvironment.enabled,
    );
    restoreEnvironment(
      'ADMIN_HARDWARE_CERTIFICATE_REQUIRED',
      originalEnvironment.required,
    );
    restoreEnvironment('ADMIN_HARDWARE_USERNAME', originalEnvironment.username);
    restoreEnvironment(
      'ADMIN_HARDWARE_CERTIFICATE_SERIALS',
      originalEnvironment.serials,
    );
  });

  function createService(sourceToken?: HardwareToken) {
    const updateQuery = {
      update: jest.fn(),
      set: jest.fn(),
      where: jest.fn(),
      andWhere: jest.fn(),
      execute: jest.fn().mockResolvedValue({ affected: 0 }),
    };
    updateQuery.update.mockReturnValue(updateQuery);
    updateQuery.set.mockReturnValue(updateQuery);
    updateQuery.where.mockReturnValue(updateQuery);
    updateQuery.andWhere.mockReturnValue(updateQuery);
    const requests = {
      exists: jest.fn().mockResolvedValue(false),
      save: jest.fn().mockImplementation((value: object) =>
        Promise.resolve({
          id: '11111111-1111-4111-8111-111111111111',
          requestedAt: new Date(),
          ...value,
        }),
      ),
      update: jest.fn().mockResolvedValue({ affected: 0 }),
      find: jest.fn().mockResolvedValue([]),
      createQueryBuilder: jest.fn().mockReturnValue(updateQuery),
    };
    const tokens = {
      findOneBy: jest.fn().mockResolvedValue(sourceToken ?? null),
      exists: jest.fn().mockResolvedValue(false),
      find: jest.fn().mockResolvedValue([]),
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue({ username: 'ivanov' }),
      findExistingUsernames: jest
        .fn()
        .mockResolvedValue(new Set(['admin1', 'ivanov', 'petrov'])),
    };
    const auditService = { record: jest.fn().mockResolvedValue(undefined) };
    const accessSessions = {
      closeUserSessions: jest.fn().mockResolvedValue(undefined),
    };
    const dataSource = { transaction: jest.fn() };
    const service = new TokenEnrollmentService(
      requests as never,
      tokens as never,
      dataSource as never,
      ldapService as never,
      auditService as never,
      {} as never,
      accessSessions as never,
      {} as never,
    );
    return {
      service,
      requests,
      tokens,
      dataSource,
      auditService,
      accessSessions,
      ldapService,
    };
  }

  const context = {
    actor: {
      username: 'testadmin',
      displayName: 'Test administrator',
      groups: ['system-admins'],
      role: 'user' as const,
      canManageSystem: true,
    },
    certificateSerial: 'BB02',
  };

  const sourceToken = {
    id: '22222222-2222-4222-8222-222222222222',
    ownerUsername: 'admin1',
    manufacturer: 'Aktiv',
    model: 'Rutoken Lite',
    deviceSerial: 'DEVICE-01',
    providerName: 'Aktiv ruToken CSP v1.0',
    containerId: 'pam-admin1-source',
    publicKeyFingerprint: 'SOURCE-PUBLIC-KEY',
    certificateSerial: 'AA01',
    certificateFingerprint: 'SOURCE-CERTIFICATE',
    certificateNotAfter: new Date('2027-10-14T00:00:00.000Z'),
    certificatePem: 'source-certificate',
    certificateChainPem: 'source-chain',
    assuranceLevel: 'REMOVABLE_KEY_CONTAINER',
    status: 'ACTIVE',
    firstUsedAt: new Date(),
    suspendedAt: null,
    lastSuspendedAt: null,
    lastRestoredAt: null,
    revokedAt: null,
  } as HardwareToken;

  it('is unavailable without an explicit local development launch', async () => {
    process.env.NODE_ENV = 'production';
    process.env.PAM_LOCAL_DEVELOPMENT_MODE = 'false';
    const { service } = createService(sourceToken);

    await expect(
      service.createTestRebind(
        {
          sourceTokenId: sourceToken.id,
          username: 'ivanov',
          validityDays: 365,
        },
        context,
      ),
    ).rejects.toBeInstanceOf(NotFoundException);
  });

  it('issues a one-time ticket without changing the old binding', async () => {
    const { service, requests, tokens } = createService(sourceToken);

    const result = await service.createTestRebind(
      {
        sourceTokenId: sourceToken.id,
        username: 'ivanov',
        validityDays: 365,
      },
      context,
    );

    expect(result.enrollmentSecret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(result.enrollment).toEqual(
      expect.objectContaining({
        username: 'ivanov',
        status: 'READY_FOR_ENROLLMENT',
        testRebindSourceOwner: 'admin1',
        testRebindSourceCertificateSerial: 'AA01',
      }),
    );
    expect(sourceToken.status).toBe('ACTIVE');
    expect(tokens.findOneBy).toHaveBeenCalledWith({ id: sourceToken.id });
    expect(requests.save).toHaveBeenCalledTimes(2);
  });

  it('rejects rebinding when the source owner no longer exists', async () => {
    const { service, ldapService, requests } = createService(sourceToken);
    ldapService.findExistingUsernames.mockResolvedValueOnce(new Set());

    await expect(
      service.createTestRebind(
        {
          sourceTokenId: sourceToken.id,
          username: 'ivanov',
          validityDays: 365,
        },
        context,
      ),
    ).rejects.toBeInstanceOf(ConflictException);

    expect(requests.save).not.toHaveBeenCalled();
  });

  it('allows the current administrator token in isolated test mode', async () => {
    const { service } = createService(sourceToken);

    const result = await service.createTestRebind(
      {
        sourceTokenId: sourceToken.id,
        username: 'ivanov',
      },
      { ...context, certificateSerial: 'AA:01' },
    );

    expect(result.enrollment.username).toBe('ivanov');
    expect(result.enrollment.status).toBe('READY_FOR_ENROLLMENT');
  });

  it('allows a pending token certificate to be reissued for the same owner', async () => {
    const pendingToken = {
      ...sourceToken,
      ownerUsername: 'petrov',
      status: 'FIRST_USE_PENDING',
      firstUsedAt: null,
    } as HardwareToken;
    const { service } = createService(pendingToken);

    const result = await service.createTestRebind(
      {
        sourceTokenId: pendingToken.id,
        username: 'petrov',
        validityDays: 365,
      },
      context,
    );

    expect(result.enrollment).toEqual(
      expect.objectContaining({
        username: 'petrov',
        status: 'READY_FOR_ENROLLMENT',
        testRebindSourceOwner: 'petrov',
        testRebindSourceCertificateSerial: 'AA01',
      }),
    );
  });

  it('restores the source token when rollback happens before first use', async () => {
    const newToken = {
      ...sourceToken,
      ownerUsername: 'ivanov',
      certificateSerial: 'CC03',
      certificateFingerprint: 'NEW-CERTIFICATE',
      status: 'FIRST_USE_PENDING',
      firstUsedAt: null,
      revokedAt: null,
    } as HardwareToken;
    const row = {
      id: '11111111-1111-4111-8111-111111111111',
      username: 'ivanov',
      operation: 'REPLACE',
      status: 'FIRST_USE_PENDING',
      requestedBy: 'testadmin',
      requestedAt: new Date(),
      expiresAt: new Date(Date.now() + 60_000),
      requestedValidityDays: 365,
      decidedBy: 'test-rebind-mode',
      decidedAt: new Date(),
      decisionComment: null,
      enrollmentSecretExpiresAt: null,
      token: newToken,
      testRebindSourceToken: newToken,
      testRebindSourceOwner: 'admin1',
      testRebindSourceCertificateSerial: 'AA01',
      testRebindSourceSnapshot: {
        ownerUsername: 'admin1',
        manufacturer: sourceToken.manufacturer,
        model: sourceToken.model,
        deviceSerial: sourceToken.deviceSerial,
        providerName: sourceToken.providerName,
        containerId: sourceToken.containerId,
        publicKeyFingerprint: sourceToken.publicKeyFingerprint,
        certificateSerial: sourceToken.certificateSerial,
        certificateFingerprint: sourceToken.certificateFingerprint,
        certificateNotAfter: sourceToken.certificateNotAfter.toISOString(),
        certificatePem: sourceToken.certificatePem,
        certificateChainPem: sourceToken.certificateChainPem,
        assuranceLevel: sourceToken.assuranceLevel,
        status: sourceToken.status,
        firstUsedAt: sourceToken.firstUsedAt?.toISOString() ?? null,
        suspendedAt: null,
        lastSuspendedAt: null,
        lastRestoredAt: null,
        revokedAt: null,
      },
      manufacturer: 'Aktiv',
      model: 'Rutoken Lite',
      deviceSerial: 'DEVICE-01',
      providerName: 'Aktiv ruToken CSP v1.0',
      assuranceLevel: 'REMOVABLE_KEY_CONTAINER',
      certificateSerial: 'CC03',
      certificateNotAfter: new Date(Date.now() + 60_000),
      failureCode: null,
      failureMessage: null,
    } as TokenEnrollmentRequest;
    const { service, dataSource, accessSessions } = createService();
    const requestQuery = chainQuery(row);
    const tokenGetOne = jest.fn().mockResolvedValue(newToken);
    const tokenQuery = chainQuery(undefined, tokenGetOne);
    const tokenRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(tokenQuery),
      save: jest
        .fn()
        .mockImplementation((value: HardwareToken) => Promise.resolve(value)),
    };
    const requestRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(requestQuery),
      save: jest
        .fn()
        .mockImplementation((value: TokenEnrollmentRequest) =>
          Promise.resolve(value),
        ),
    };
    dataSource.transaction.mockImplementation(
      (
        callback: (manager: {
          getRepository: (entity: unknown) => unknown;
          query: (...args: unknown[]) => Promise<unknown>;
        }) => unknown,
      ) =>
        callback({
          getRepository: (entity: unknown) =>
            entity === HardwareToken ? tokenRepository : requestRepository,
          query: jest.fn().mockResolvedValue([]),
        }),
    );
    jest
      .spyOn(
        service as unknown as {
          loadSensitiveRequest: (id: string) => Promise<TokenEnrollmentRequest>;
        },
        'loadSensitiveRequest',
      )
      .mockResolvedValue(row);

    await expect(service.rollbackTestRebind(row.id, context)).resolves.toEqual(
      expect.objectContaining({ status: 'CANCELLED' }),
    );
    expect(newToken.status).toBe('ACTIVE');
    expect(newToken.ownerUsername).toBe('admin1');
    expect(newToken.certificateSerial).toBe('AA01');
    expect(accessSessions.closeUserSessions).toHaveBeenCalledWith('ivanov');
    expect(requestQuery.setLock).toHaveBeenCalledWith(
      'pessimistic_write',
      undefined,
      ['request'],
    );
  });

  it('switches the physical token to the new owner only after proof succeeds', async () => {
    const enrollmentSecret = 'A'.repeat(43);
    const challenge = Buffer.from('test-rebind-proof-challenge');
    const certificateDirectory = resolve(process.cwd(), 'certs');
    const certificateFile = readdirSync(certificateDirectory)
      .filter((name) => /^ivanov-[A-Fa-f0-9]+-cert\.pem$/.test(name))
      .sort()
      .at(-1);
    if (!certificateFile)
      throw new Error('ivanov certificate fixture not found');
    const certificatePem = readFileSync(
      resolve(certificateDirectory, certificateFile),
      'utf8',
    );
    const certificate = new X509Certificate(certificatePem);
    const signature = Buffer.from('test-signature');
    const row = {
      id: '11111111-1111-4111-8111-111111111111',
      username: 'ivanov',
      operation: 'REPLACE',
      status: 'CERTIFICATE_ISSUED',
      requestedBy: 'testadmin',
      requestedAt: new Date(),
      expiresAt: new Date(Date.now() + 60_000),
      requestedValidityDays: 365,
      decidedBy: 'test-rebind-mode',
      decidedAt: new Date(),
      decisionComment: null,
      enrollmentSecretHash: null,
      enrollmentSecretExpiresAt: new Date(Date.now() + 60_000),
      enrollmentSecretAttempts: 0,
      enrollmentSecretConsumedAt: new Date(),
      enrollmentRunSecretHash: createHash('sha256')
        .update(enrollmentSecret, 'utf8')
        .digest('base64url'),
      enrollmentRunExpiresAt: new Date(Date.now() + 60_000),
      enrollmentRunClaimedAt: new Date(),
      manufacturer: 'Aktiv',
      model: 'Rutoken Lite',
      deviceSerial: 'DEVICE-01',
      providerName: 'Aktiv ruToken CSP v1.0',
      containerId: 'pam-ivanov-test',
      assuranceLevel: 'REMOVABLE_KEY_CONTAINER',
      publicKeyFingerprint: createHash('sha256')
        .update(certificate.publicKey.export({ type: 'spki', format: 'der' }))
        .digest('base64url'),
      certificatePem,
      certificateChainPem: '',
      certificateSerial: 'CC03',
      certificateFingerprint: 'DD04',
      certificateNotAfter: new Date(Date.now() + 60_000),
      proofChallengeHash: createHash('sha256')
        .update(challenge)
        .digest('base64url'),
      proofExpiresAt: new Date(Date.now() + 60_000),
      token: null,
      testRebindSourceToken: sourceToken,
      testRebindSourceOwner: 'admin1',
      testRebindSourceCertificateSerial: 'AA01',
      testRebindSourceDeviceSerial: 'DEVICE-01',
      completedAt: null,
      failureCode: null,
      failureMessage: null,
    } as TokenEnrollmentRequest;
    const { service, dataSource, accessSessions } = createService();
    jest
      .spyOn(
        service as unknown as {
          loadSensitiveRequest: (id: string) => Promise<TokenEnrollmentRequest>;
        },
        'loadSensitiveRequest',
      )
      .mockResolvedValue(row);
    jest
      .spyOn(
        service as unknown as {
          verifyTokenProof: (
            certificate: X509Certificate,
            challenge: Buffer,
            signature: Buffer,
          ) => boolean;
        },
        'verifyTokenProof',
      )
      .mockReturnValue(true);

    const requestQuery = chainQuery(row);
    const tokenGetOne = jest
      .fn()
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce(sourceToken);
    const tokenQuery = chainQuery(undefined, tokenGetOne);
    const savedTokens: HardwareToken[] = [];
    const tokenRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(tokenQuery),
      findOneBy: jest.fn().mockResolvedValue(null),
      save: jest.fn().mockImplementation((value: HardwareToken) => {
        const saved = value.id
          ? value
          : {
              id: '33333333-3333-4333-8333-333333333333',
              ...value,
            };
        savedTokens.push(saved);
        return Promise.resolve(saved);
      }),
    };
    const requestRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(requestQuery),
      save: jest
        .fn()
        .mockImplementation((value: TokenEnrollmentRequest) =>
          Promise.resolve(value),
        ),
    };
    dataSource.transaction.mockImplementation(
      (
        callback: (manager: {
          getRepository: (entity: unknown) => unknown;
          query: (...args: unknown[]) => Promise<unknown>;
        }) => unknown,
      ) =>
        callback({
          getRepository: (entity: unknown) =>
            entity === HardwareToken ? tokenRepository : requestRepository,
          query: jest.fn().mockResolvedValue([]),
        }),
    );

    const result = await service.completeProof(row.id, enrollmentSecret, {
      challenge: challenge.toString('base64'),
      signature: signature.toString('base64'),
    });

    expect(row.testRebindSourceSnapshot).toEqual(
      expect.objectContaining({
        ownerUsername: 'admin1',
        certificateSerial: 'AA01',
        status: 'ACTIVE',
      }),
    );
    expect(result).toEqual(
      expect.objectContaining({
        username: 'ivanov',
        status: 'FIRST_USE_PENDING',
      }),
    );
    expect(savedTokens).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: sourceToken.id,
          ownerUsername: 'ivanov',
          deviceSerial: 'DEVICE-01',
          status: 'FIRST_USE_PENDING',
        }),
      ]),
    );
    expect(accessSessions.closeUserSessions).toHaveBeenCalledWith('admin1');
    expect(accessSessions.closeUserSessions).toHaveBeenCalledWith('ivanov');
    expect(requestQuery.setLock).toHaveBeenCalledWith(
      'pessimistic_write',
      undefined,
      ['request'],
    );
  });
});

function chainQuery(
  value?: unknown,
  getOne = jest.fn().mockResolvedValue(value),
) {
  const query = {
    leftJoinAndSelect: jest.fn(),
    addSelect: jest.fn(),
    where: jest.fn(),
    andWhere: jest.fn(),
    setLock: jest.fn(),
    getOne,
  };
  query.leftJoinAndSelect.mockReturnValue(query);
  query.addSelect.mockReturnValue(query);
  query.where.mockReturnValue(query);
  query.andWhere.mockReturnValue(query);
  query.setLock.mockReturnValue(query);
  return query;
}

function restoreEnvironment(name: string, value: string | undefined): void {
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}
