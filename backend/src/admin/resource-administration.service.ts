import { randomUUID } from 'node:crypto';

import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { AccessSessionService } from '../access/access-session.service';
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
  connectorType: string;
  targetUrl: string | null;
  sessionTtlSeconds: number;
  active: boolean;
  createdAt: Date;
  updatedAt: Date;
}

@Injectable()
export class ResourceAdministrationService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
    private readonly configService: ConfigService,
    private readonly accessSessionService: AccessSessionService,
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
    this.requireAllowedTarget(
      input.targetUrl,
      input.connectorType ?? 'http_basic',
    );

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
        allowedAction: input.allowedAction ?? 'open_session',
        connectorType: input.connectorType ?? 'http_basic',
        targetUrl: input.targetUrl,
        sessionTtlSeconds: input.sessionTtlSeconds ?? 300,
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
    const updated = await this.dataSource.transaction(async (entityManager) => {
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

      if (input.connectorType !== undefined) {
        resource.connectorType = input.connectorType;
      }

      if (input.targetUrl !== undefined) {
        resource.targetUrl = input.targetUrl;
      }

      if (input.sessionTtlSeconds !== undefined) {
        resource.sessionTtlSeconds = input.sessionTtlSeconds;
      }

      if (input.active !== undefined) {
        resource.active = input.active;
      }

      if (resource.active) {
        this.requireAllowedTarget(resource.targetUrl, resource.connectorType);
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

    if (!updated.active) {
      await this.accessSessionService.closeResourceSessions(updated.code);
    }

    return updated;
  }

  private toSummary(resource: Resource): ResourceAdministrationSummary {
    return {
      code: resource.code,
      name: resource.name,
      description: resource.description,
      vaultMount: resource.vaultMount,
      vaultPath: resource.vaultPath,
      allowedAction: resource.allowedAction,
      connectorType: resource.connectorType,
      targetUrl: resource.targetUrl,
      sessionTtlSeconds: resource.sessionTtlSeconds,
      active: resource.active,
      createdAt: resource.createdAt,
      updatedAt: resource.updatedAt,
    };
  }

  private requireAllowedTarget(
    target: string | null,
    connectorType: string,
  ): void {
    if (!target) {
      throw new BadRequestException(
        'Для активного ресурса требуется целевой URL',
      );
    }

    let url: URL;

    try {
      url = new URL(target);
    } catch {
      throw new BadRequestException('Указан некорректный целевой URL');
    }

    if (connectorType === 'postgres_broker') {
      const database = decodeURIComponent(url.pathname.replace(/^\/+/, ''));

      if (
        url.protocol !== 'postgresql:' ||
        !['127.0.0.1', 'localhost', '::1'].includes(url.hostname) ||
        url.username ||
        url.password ||
        database !== 'protected_resource_demo'
      ) {
        throw new BadRequestException(
          'PostgreSQL broker target must be the credential-free local demonstration database',
        );
      }

      return;
    }

    if (url.protocol !== 'https:' || url.username || url.password) {
      throw new BadRequestException(
        'Целевой URL не соответствует требованиям безопасности',
      );
    }

    const authority = `${url.hostname.toLowerCase()}:${url.port || '443'}`;
    const allowedTargets = new Set(
      (this.configService.get<string>('ACCESS_TARGET_ALLOWLIST') ?? '')
        .split(',')
        .map((value) => value.trim().toLowerCase())
        .filter(Boolean),
    );

    if (!allowedTargets.has(authority)) {
      throw new BadRequestException(
        'Целевой URL отсутствует в ACCESS_TARGET_ALLOWLIST',
      );
    }
  }
}
