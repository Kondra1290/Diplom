import { ForbiddenException, Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { EnrollmentStation } from '../admin/token-enrollment.entity';

export function normalizeClientIp(value: string | undefined): string {
  const address = (value ?? '').trim();
  if (address === '::1') return '127.0.0.1';
  if (address.startsWith('::ffff:')) return address.slice(7);
  return address;
}

@Injectable()
export class AdministratorStationBindingService {
  constructor(
    @InjectRepository(EnrollmentStation)
    private readonly stations: Repository<EnrollmentStation>,
  ) {}

  async assertAdministrativeAccess(
    administratorUsername: string,
    ipAddress: string | undefined,
  ): Promise<void> {
    const username = administratorUsername.trim().toLowerCase();
    const normalizedIp = normalizeClientIp(ipAddress);
    const stationAtAddress = normalizedIp
      ? await this.stations.findOneBy({
          registeredIpAddress: normalizedIp,
          active: true,
        })
      : null;

    if (
      stationAtAddress &&
      stationAtAddress.administratorUsername.toLowerCase() !== username
    ) {
      throw new ForbiddenException(
        `С этой Enrollment Station разрешён вход только администратору ${stationAtAddress.administratorUsername}`,
      );
    }

    const assignedStation = await this.stations.findOneBy({
      administratorUsername: username,
      active: true,
    });
    if (!assignedStation) return;

    if (!stationAtAddress || stationAtAddress.id !== assignedStation.id) {
      throw new ForbiddenException(
        `Администратор ${username} может работать только с Enrollment Station ${assignedStation.name}`,
      );
    }
  }
}
