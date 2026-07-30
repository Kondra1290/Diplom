import { randomUUID } from 'node:crypto';

import {
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import { CreateResourceDto } from './dto/create-resource.dto';
import { UpdateResourceDto } from './dto/update-resource.dto';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

export interface ResourceAdministrationSummary {
  code: string;
  name: string;
  description: string | null;
  vaultMount: string;
  vaultPath: string;
  allowedAction: string;
  active: boolean;
  createdAt: Date;
  updatedAt: Date;
}

@Injectable()
export class ResourceAdministrationService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
  ) {}

  async list(): Promise<ResourceAdministrationSummary[]> {
    const resources = await this.dataSource.getRepository(Resource).find({
      order: { name: 'ASC' },
    });

    return resources.map((resource) => this.toSummary(resource));
  }

  async create(
    input: CreateResourceDto,
    context: AdministrationContext,
  ): Promise<ResourceAdministrationSummary> {
    return this.dataSource.transaction(async (entityManager) => {
      const repository = entityManager.getRepository(Resource);
      const existing = await repository.findOneBy({ code: input.code });

      if (existing) {
        throw new ConflictException('Ресурс с таким кодом уже существует');
      }

      const resource = repository.create({
        code: input.code,
        name: input.name.trim(),
        description: input.description?.trim() || null,
        vaultMount: input.vaultMount,
        vaultPath: input.vaultPath,
        allowedAction: input.allowedAction ?? 'read_secret',
        active: input.active ?? true,
      });
      const saved = await repository.save(resource);

      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'RESOURCE_CREATED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'create_resource',
          objectTypeCode: 'SECRET_RESOURCE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: saved.code,
          ipAddress: context.ipAddress,
          message: 'Ресурс добавлен в каталог',
        },
        entityManager,
      );

      return this.toSummary(saved);
    });
  }

  async update(
    code: string,
    input: UpdateResourceDto,
    context: AdministrationContext,
  ): Promise<ResourceAdministrationSummary> {
    return this.dataSource.transaction(async (entityManager) => {
      const repository = entityManager.getRepository(Resource);
      const resource = await repository.findOneBy({ code });

      if (!resource) {
        throw new NotFoundException('Ресурс не найден');
      }

      if (input.name !== undefined) {
        resource.name = input.name.trim();
      }

      if (input.description !== undefined) {
        resource.description = input.description.trim() || null;
      }

      if (input.vaultMount !== undefined) {
        resource.vaultMount = input.vaultMount;
      }

      if (input.vaultPath !== undefined) {
        resource.vaultPath = input.vaultPath;
      }

      if (input.allowedAction !== undefined) {
        resource.allowedAction = input.allowedAction;
      }

      if (input.active !== undefined) {
        resource.active = input.active;
      }

      const saved = await repository.save(resource);

      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'RESOURCE_UPDATED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'update_resource',
          objectTypeCode: 'SECRET_RESOURCE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: saved.code,
          ipAddress: context.ipAddress,
          message: saved.active
            ? 'Параметры ресурса обновлены'
            : 'Ресурс отключён',
        },
        entityManager,
      );

      return this.toSummary(saved);
    });
  }

  private toSummary(resource: Resource): ResourceAdministrationSummary {
    return {
      code: resource.code,
      name: resource.name,
      description: resource.description,
      vaultMount: resource.vaultMount,
      vaultPath: resource.vaultPath,
      allowedAction: resource.allowedAction,
      active: resource.active,
      createdAt: resource.createdAt,
      updatedAt: resource.updatedAt,
    };
  }
}
