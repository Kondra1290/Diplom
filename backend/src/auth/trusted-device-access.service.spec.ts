import { UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DataSource, Repository } from 'typeorm';

import { TrustedDevice } from '../admin/trusted-device.entity';
import { AuditService } from '../audit/audit.service';
import {
  readCookieValue,
  TrustedDeviceAccessService,
} from './trusted-device-access.service';
import { TrustedDeviceAuthGrant } from './trusted-device-grant.entity';
import { TrustedDeviceSession } from './trusted-device-session.entity';

describe('TrustedDeviceAccessService', () => {
  const rawGrant = 'A'.repeat(43);
  const device = {
    id: '550e8400-e29b-41d4-a716-446655440000',
    name: 'WORKSTATION-1',
    status: 'ACTIVE',
    certificateSerial: 'AA01',
    certificateFingerprint: 'registered-device-fingerprint',
    certificateNotAfter: new Date('2030-01-01T00:00:00Z'),
  } as TrustedDevice;

  function createSubject(grant: TrustedDeviceAuthGrant) {
    const queryBuilder = {
      innerJoinAndSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      setLock: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(grant),
    };
    const grantRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(queryBuilder),
      save: jest.fn((value: TrustedDeviceAuthGrant) => Promise.resolve(value)),
    };
    const sessionRepository = {
      save: jest.fn((value: Partial<TrustedDeviceSession>) =>
        Promise.resolve({
          ...value,
          id: 'session-id',
        }),
      ),
    };
    const manager = {
      getRepository: jest.fn((entity: unknown) =>
        entity === TrustedDeviceAuthGrant ? grantRepository : sessionRepository,
      ),
    };
    const dataSource = {
      transaction: jest.fn((operation: (value: typeof manager) => unknown) =>
        Promise.resolve(operation(manager)),
      ),
    };
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    const config = {
      get: jest.fn((_name: string, fallback: string) => fallback),
    };
    const subject = new TrustedDeviceAccessService(
      {} as Repository<TrustedDevice>,
      {} as Repository<TrustedDeviceAuthGrant>,
      {} as Repository<TrustedDeviceSession>,
      dataSource as unknown as DataSource,
      config as unknown as ConfigService,
      audit as unknown as AuditService,
    );
    return { subject, sessionRepository };
  }

  it('issues a grant only for the exact registered device certificate', async () => {
    const devices = {
      findOneBy: jest.fn().mockResolvedValue(device),
    };
    const grants = {
      save: jest
        .fn()
        .mockImplementation((value: TrustedDeviceAuthGrant) =>
          Promise.resolve(value),
        ),
    };
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    const config = {
      get: jest.fn((_name: string, fallback: string) => fallback),
    };
    const subject = new TrustedDeviceAccessService(
      devices as never,
      grants as never,
      {} as Repository<TrustedDeviceSession>,
      {} as DataSource,
      config as unknown as ConfigService,
      audit as unknown as AuditService,
    );

    await expect(
      subject.issueGrant(
        device.id,
        'AA:01',
        'registered-device-fingerprint',
        '192.0.2.10',
      ),
    ).resolves.toMatchObject({ deviceId: device.id });
    await expect(
      subject.issueGrant(
        device.id,
        'AA:01',
        'copied-or-substituted-certificate',
        '192.0.2.10',
      ),
    ).rejects.toBeInstanceOf(UnauthorizedException);
  });

  function activeGrant(sourceIp: string): TrustedDeviceAuthGrant {
    return {
      id: 'grant-id',
      device,
      sourceIp,
      consumedAt: null,
      expiresAt: new Date(Date.now() + 60_000),
    } as TrustedDeviceAuthGrant;
  }

  it('rejects a grant consumed from a different client address', async () => {
    const { subject, sessionRepository } = createSubject(
      activeGrant('192.0.2.10'),
    );

    await expect(
      subject.consumeGrant(rawGrant, 'alice', '01:23', '192.0.2.11'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    expect(sessionRepository.save).not.toHaveBeenCalled();
  });

  it('normalizes an IPv4-mapped address before binding the user session', async () => {
    const grant = activeGrant('192.0.2.10');
    const { subject, sessionRepository } = createSubject(grant);

    await expect(
      subject.consumeGrant(rawGrant, 'alice', '01:23', '::ffff:192.0.2.10'),
    ).resolves.toMatchObject({
      deviceId: device.id,
      deviceName: device.name,
    });
    expect(grant.consumedByUsername).toBe('alice');
    expect(sessionRepository.save).toHaveBeenCalledWith(
      expect.objectContaining({ sourceIp: '192.0.2.10' }),
    );
  });

  it('creates an eight-hour browser session by default', async () => {
    const { subject, sessionRepository } = createSubject(
      activeGrant('192.0.2.10'),
    );
    const startedAt = Date.now();

    await subject.consumeGrant(rawGrant, 'alice', '01:23', '192.0.2.10');

    const savedSession = sessionRepository.save.mock.calls[0][0];
    expect(savedSession.expiresAt.getTime()).toBeGreaterThanOrEqual(
      startedAt + 480 * 60_000,
    );
    expect(savedSession.expiresAt.getTime()).toBeLessThanOrEqual(
      Date.now() + 480 * 60_000,
    );
    expect(savedSession.tokenHash).not.toMatch(/^handoff:/);
  });

  it('does not accept an agent handoff token as a browser session before exchange', async () => {
    const sessions = {
      findOneBy: jest.fn(
        (lookup: {
          tokenHash: string;
        }): Promise<TrustedDeviceSession | null> => {
          void lookup;
          return Promise.resolve(null);
        },
      ),
    };
    const subject = new TrustedDeviceAccessService(
      {} as Repository<TrustedDevice>,
      {} as Repository<TrustedDeviceAuthGrant>,
      sessions as never,
      {} as DataSource,
      { get: jest.fn((_name: string, fallback: string) => fallback) } as never,
      { record: jest.fn() } as never,
    );

    await expect(
      subject.authenticateSession('S'.repeat(43), '192.0.2.10'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    const lookup = sessions.findOneBy.mock.calls[0][0];
    expect(lookup.tokenHash).not.toMatch(/^handoff:/);
  });

  it('stores a JSON agent token in the separate browser-handoff namespace', async () => {
    const { subject, sessionRepository } = createSubject(
      activeGrant('192.0.2.10'),
    );

    await subject.consumeGrant(
      rawGrant,
      'alice',
      '01:23',
      '192.0.2.10',
      false,
      true,
    );

    const savedSession = sessionRepository.save.mock.calls[0][0];
    expect(savedSession.tokenHash).toMatch(/^handoff:/);
  });

  it('exchanges an agent handoff token once and marks the browser session', async () => {
    const pendingSession = {
      id: 'session-id',
      tokenHash: 'pending-token-hash',
      username: 'alice',
      userCertificateSerial: '0123',
      sourceIp: '192.0.2.10',
      device,
      createdAt: new Date(),
      expiresAt: new Date(Date.now() + 60_000),
      lastSeenAt: new Date(),
      presenceRequired: false,
      presenceExpiresAt: null,
      revokedAt: null,
    } as TrustedDeviceSession;
    const query = {
      innerJoinAndSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      setLock: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(pendingSession),
    };
    const repository = {
      createQueryBuilder: jest.fn().mockReturnValue(query),
      save: jest
        .fn()
        .mockImplementation((value: TrustedDeviceSession) =>
          Promise.resolve(value),
        ),
    };
    const manager = {
      getRepository: jest.fn().mockReturnValue(repository),
    };
    const dataSource = {
      transaction: jest.fn(
        (operation: (value: typeof manager) => Promise<TrustedDeviceSession>) =>
          operation(manager),
      ),
    };
    const devices = { update: jest.fn().mockResolvedValue(undefined) };
    const subject = new TrustedDeviceAccessService(
      devices as never,
      {} as Repository<TrustedDeviceAuthGrant>,
      {} as Repository<TrustedDeviceSession>,
      dataSource as never,
      { get: jest.fn((_name: string, fallback: string) => fallback) } as never,
      { record: jest.fn() } as never,
    );

    const result = await subject.exchangeSessionToken(
      'S'.repeat(43),
      '192.0.2.10',
    );

    expect(result.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(result.token).not.toBe('S'.repeat(43));
    expect(pendingSession.tokenHash).not.toMatch(/^handoff:/);
    expect(repository.save).toHaveBeenCalledWith(pendingSession);
  });

  it.each([
    ['expired', new Date(Date.now() - 61_000), true],
    ['already used', new Date(), false],
  ])(
    'rejects an %s browser handoff token',
    async (_label, createdAt, tokenFound) => {
      const pendingSession = {
        id: 'session-id',
        tokenHash: 'pending-token-hash',
        username: 'alice',
        userCertificateSerial: '0123',
        sourceIp: '192.0.2.10',
        device,
        createdAt,
        expiresAt: new Date(Date.now() + 60_000),
        lastSeenAt: new Date(),
        presenceRequired: false,
        presenceExpiresAt: null,
        revokedAt: null,
      } as TrustedDeviceSession;
      const query = {
        innerJoinAndSelect: jest.fn().mockReturnThis(),
        where: jest.fn().mockReturnThis(),
        setLock: jest.fn().mockReturnThis(),
        getOne: jest.fn().mockResolvedValue(tokenFound ? pendingSession : null),
      };
      const repository = {
        createQueryBuilder: jest.fn().mockReturnValue(query),
        save: jest.fn(),
      };
      const manager = {
        getRepository: jest.fn().mockReturnValue(repository),
      };
      const dataSource = {
        transaction: jest.fn(
          (
            operation: (value: typeof manager) => Promise<TrustedDeviceSession>,
          ) => operation(manager),
        ),
      };
      const subject = new TrustedDeviceAccessService(
        {} as Repository<TrustedDevice>,
        {} as Repository<TrustedDeviceAuthGrant>,
        {} as Repository<TrustedDeviceSession>,
        dataSource as never,
        {
          get: jest.fn((_name: string, fallback: string) => fallback),
        } as never,
        { record: jest.fn() } as never,
      );

      await expect(
        subject.exchangeSessionToken('S'.repeat(43), '192.0.2.10'),
      ).rejects.toBeInstanceOf(UnauthorizedException);
      expect(repository.save).not.toHaveBeenCalled();
    },
  );

  it('creates a separate hashed presence lease for a hardware-token session', async () => {
    const { subject, sessionRepository } = createSubject(
      activeGrant('192.0.2.10'),
    );

    const result = await subject.consumeGrant(
      rawGrant,
      'alice',
      '01:23',
      '192.0.2.10',
      true,
    );

    expect(result.presenceRequired).toBe(true);
    expect(result.presenceToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(result.presenceExpiresAt).toBeInstanceOf(Date);
    const savedPresenceSession = sessionRepository.save.mock.calls[0][0];
    expect(savedPresenceSession.presenceRequired).toBe(true);
    expect(savedPresenceSession.presenceTokenHash).toMatch(
      /^[A-Za-z0-9_-]{43}$/,
    );
    expect(savedPresenceSession.presenceLastConfirmedAt).toBeNull();
    expect(savedPresenceSession.presenceExpiresAt).toBeInstanceOf(Date);
    expect(savedPresenceSession.presenceTokenHash).not.toBe(
      result.presenceToken,
    );
  });

  it('extends and rotates a presence lease only for a valid one-time marker', async () => {
    const presenceToken = 'P'.repeat(43);
    const session = {
      id: 'session-id',
      tokenHash: 'browser-token-hash',
      username: 'alice',
      userCertificateSerial: '0123',
      sourceIp: '192.0.2.10',
      device,
      expiresAt: new Date('2030-01-01T00:00:00Z'),
      lastSeenAt: new Date(),
      presenceRequired: true,
      presenceTokenHash: 'stored-hash',
      presenceLastConfirmedAt: null,
      presenceExpiresAt: new Date(Date.now() + 5_000),
      revokedAt: null,
    } as TrustedDeviceSession;
    const query = {
      addSelect: jest.fn().mockReturnThis(),
      innerJoinAndSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      setLock: jest.fn().mockReturnThis(),
      getOne: jest
        .fn()
        .mockResolvedValueOnce(session)
        .mockResolvedValueOnce(null),
    };
    const sessions = {
      createQueryBuilder: jest.fn().mockReturnValue(query),
      save: jest.fn().mockImplementation((value) => Promise.resolve(value)),
    };
    const manager = {
      getRepository: jest.fn().mockReturnValue(sessions),
    };
    const dataSource = {
      transaction: jest.fn(
        (operation: (value: typeof manager) => Promise<unknown>) =>
          operation(manager),
      ),
    };
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    const subject = new TrustedDeviceAccessService(
      {} as Repository<TrustedDevice>,
      {} as Repository<TrustedDeviceAuthGrant>,
      sessions as never,
      dataSource as unknown as DataSource,
      {
        get: jest.fn((_name: string, fallback: string) => fallback),
      } as unknown as ConfigService,
      audit as unknown as AuditService,
    );

    const confirmed = await subject.confirmTokenPresence(
      presenceToken,
      '192.0.2.10',
    );

    expect(confirmed.sessionId).toBe('session-id');
    expect(confirmed.presenceToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(confirmed.presenceToken).not.toBe(presenceToken);
    expect(confirmed.expiresAt.getTime()).toBeGreaterThan(Date.now());
    expect(session.presenceLastConfirmedAt).toBeInstanceOf(Date);
    expect(session.presenceExpiresAt).toBeInstanceOf(Date);
    expect(session.presenceTokenHash).not.toBe('stored-hash');
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'HARDWARE_TOKEN_PRESENCE_CONFIRMED',
        sessionId: 'session-id',
      }),
    );
    await expect(
      subject.confirmTokenPresence(
        presenceToken,
        '192.0.2.10',
      ),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    subject.onModuleDestroy();
  });

  it('treats IPv4 and IPv6 loopback addresses as the same workstation', async () => {
    const grant = activeGrant('127.0.0.1');
    const { subject, sessionRepository } = createSubject(grant);

    await expect(
      subject.consumeGrant(rawGrant, 'alice', '01:23', '::1'),
    ).resolves.toMatchObject({
      deviceId: device.id,
      deviceName: device.name,
    });
    expect(sessionRepository.save).toHaveBeenCalledWith(
      expect.objectContaining({ sourceIp: '127.0.0.1' }),
    );
  });

  it('accepts a legacy IPv6 loopback grant from an IPv4 browser request', async () => {
    const grant = activeGrant('::1');
    const { subject } = createSubject(grant);

    await expect(
      subject.consumeGrant(rawGrant, 'alice', '01:23', '127.0.0.1'),
    ).resolves.toMatchObject({ deviceId: device.id });
  });

  it('revokes active browser sessions for an exact user certificate', async () => {
    const query = {
      update: jest.fn().mockReturnThis(),
      set: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      andWhere: jest.fn().mockReturnThis(),
      execute: jest.fn().mockResolvedValue({ affected: 2 }),
    };
    const sessions = {
      createQueryBuilder: jest.fn().mockReturnValue(query),
    };
    const subject = new TrustedDeviceAccessService(
      {} as Repository<TrustedDevice>,
      {} as Repository<TrustedDeviceAuthGrant>,
      sessions as never,
      {} as DataSource,
      { get: jest.fn() } as unknown as ConfigService,
      { record: jest.fn() } as unknown as AuditService,
    );

    await expect(
      subject.revokeUserCertificateSessions('Admin1', 'AA:01'),
    ).resolves.toBe(2);
    expect(query.where).toHaveBeenCalledWith('LOWER(username) = :username', {
      username: 'admin1',
    });
    expect(query.andWhere).toHaveBeenCalledWith(
      'user_certificate_serial = :certificateSerial',
      { certificateSerial: 'AA01' },
    );
  });

  it('revokes an expired presence lease and notifies resource-session handlers', async () => {
    const expiredSession = {
      id: 'session-id',
      username: 'alice',
      userCertificateSerial: '0123',
      device,
      presenceRequired: true,
      presenceExpiresAt: new Date('2029-12-31T23:59:00Z'),
      expiresAt: new Date('2030-01-01T01:00:00Z'),
      revokedAt: null,
    } as TrustedDeviceSession;
    const selectQuery = {
      innerJoinAndSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      andWhere: jest.fn().mockReturnThis(),
      getMany: jest.fn().mockResolvedValue([expiredSession]),
    };
    const updateQuery = {
      update: jest.fn().mockReturnThis(),
      set: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      andWhere: jest.fn().mockReturnThis(),
      execute: jest.fn().mockResolvedValue({ affected: 1 }),
    };
    const sessions = {
      createQueryBuilder: jest
        .fn()
        .mockImplementation((alias?: string) =>
          alias ? selectQuery : updateQuery,
        ),
    };
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    const subject = new TrustedDeviceAccessService(
      {} as Repository<TrustedDevice>,
      {} as Repository<TrustedDeviceAuthGrant>,
      sessions as never,
      {} as DataSource,
      { get: jest.fn((_name: string, fallback: string) => fallback) } as never,
      audit as never,
    );
    const handler = jest.fn().mockResolvedValue(undefined);
    subject.registerTokenPresenceExpirationHandler(handler);
    const now = new Date('2030-01-01T00:00:00Z');

    await expect(subject.expireTokenPresenceLeases(now)).resolves.toBe(1);
    expect(handler).toHaveBeenCalledWith({
      sessionId: 'session-id',
      username: 'alice',
      userCertificateSerial: '0123',
      deviceId: device.id,
    });
    expect(updateQuery.set).toHaveBeenCalledWith({ revokedAt: now });
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'HARDWARE_TOKEN_PRESENCE_EXPIRED',
        sessionId: 'session-id',
      }),
    );
    subject.onModuleDestroy();
  });
});

describe('readCookieValue', () => {
  it('reads an encoded cookie and safely ignores malformed encoding', () => {
    expect(readCookieValue('a=1; target=hello%20world', 'target')).toBe(
      'hello world',
    );
    expect(readCookieValue('target=%E0%A4%A', 'target')).toBeUndefined();
  });
});
