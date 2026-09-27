import { ForbiddenException } from '@nestjs/common';
import type { Repository } from 'typeorm';

import type { EnrollmentStation } from '../admin/token-enrollment.entity';
import {
  AdministratorStationBindingService,
  normalizeClientIp,
} from './administrator-station-binding.service';

describe('AdministratorStationBindingService', () => {
  const station = {
    id: 'station-02',
    name: 'pam-enrollment-station-02',
    administratorUsername: 'admin2',
    registeredIpAddress: '192.168.56.105',
    active: true,
  } as EnrollmentStation;

  function createService(results: Array<EnrollmentStation | null>) {
    const findOneBy = jest.fn(() => Promise.resolve(results.shift() ?? null));
    const repository = {
      findOneBy,
    } as unknown as Repository<EnrollmentStation>;
    return new AdministratorStationBindingService(repository);
  }

  it('normalizes IPv4-mapped addresses', () => {
    expect(normalizeClientIp('::ffff:192.168.56.105')).toBe('192.168.56.105');
    expect(normalizeClientIp('::1')).toBe('127.0.0.1');
  });

  it('allows admin2 from the station assigned to admin2', async () => {
    const service = createService([station, station]);

    await expect(
      service.assertAdministrativeAccess('admin2', '192.168.56.105'),
    ).resolves.toBeUndefined();
  });

  it('rejects another administrator from the admin2 station', async () => {
    const service = createService([station]);

    await expect(
      service.assertAdministrativeAccess('admin1', '192.168.56.105'),
    ).rejects.toBeInstanceOf(ForbiddenException);
  });

  it('rejects admin2 outside the assigned station', async () => {
    const service = createService([null, station]);

    await expect(
      service.assertAdministrativeAccess('admin2', '192.168.56.1'),
    ).rejects.toBeInstanceOf(ForbiddenException);
  });

  it('keeps a legacy administrator without an active station accessible', async () => {
    const service = createService([null, null]);

    await expect(
      service.assertAdministrativeAccess('admin1', '127.0.0.1'),
    ).resolves.toBeUndefined();
  });
});
