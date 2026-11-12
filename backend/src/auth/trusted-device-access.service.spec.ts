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
});

describe('readCookieValue', () => {
  it('reads an encoded cookie and safely ignores malformed encoding', () => {
    expect(readCookieValue('a=1; target=hello%20world', 'target')).toBe(
      'hello world',
    );
    expect(readCookieValue('target=%E0%A4%A', 'target')).toBeUndefined();
  });
});
