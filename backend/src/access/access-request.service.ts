import { Injectable, ServiceUnavailableException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import { AccessRequest, AccessRequestStatus } from './access-request.entity';

@Injectable()
export class AccessRequestService {
  constructor(
    @InjectRepository(AccessRequest)
    private readonly accessRequestRepository: Repository<AccessRequest>,
  ) {}

  async createPending(
    correlationId: string,
    resource: Resource,
    actorUsername: string,
    action: string,
    ipAddress?: string,
  ): Promise<void> {
    try {
      await this.accessRequestRepository.save({
        correlationId,
        resource,
        actorUsername,
        actorRole: null,
        actorGroups: null,
        action,
        status: 'PENDING',
        ipAddress: ipAddress ?? null,
        decidedAt: null,
      });
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось зарегистрировать заявку на доступ',
      );
    }
  }

  async setIdentity(
    correlationId: string,
    identity: LdapUserIdentity,
  ): Promise<void> {
    await this.update(correlationId, {
      actorUsername: identity.username,
      actorRole: identity.role,
      actorGroups: identity.groups.join(','),
    });
  }

  async setStatus(
    correlationId: string,
    status: AccessRequestStatus,
  ): Promise<void> {
    await this.update(correlationId, {
      status,
      decidedAt: status === 'PENDING' ? null : new Date(),
    });
  }

  private async update(
    correlationId: string,
    changes: Partial<AccessRequest>,
  ): Promise<void> {
    try {
      const result = await this.accessRequestRepository.update(
        { correlationId },
        changes,
      );

      if (result.affected !== 1) {
        throw new Error('Access request was not found');
      }
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось обновить состояние заявки на доступ',
      );
    }
  }
}
