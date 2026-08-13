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
import { CredentialReference } from '../resources/credential-reference.entity';
import { CreateResourceDto } from './dto/create-resource.dto';
import { UpdateResourceDto } from './dto/update-resource.dto';
import { CredentialRotationJob } from './credential-rotation.entity';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

export interface ResourceAdministrationSummary {
  code: string;
  name: string;
  description: string | null;
  credentialReference: {
    id: string;
    label: string;
  };
  allowedAction: string;
  connectorType: string;
  targetUrl: string | null;
  sessionTtlSeconds: number;
  active: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export interface CredentialReferenceSummary {
  id: string;
  label: string;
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
    const [resources, credentialReferences] = await Promise.all([
      this.dataSource.getRepository(Resource).find({ order: { name: 'ASC' } }),
      this.dataSource.getRepository(CredentialReference).find(),
    ]);
    const referencesById = new Map(
      credentialReferences.map((reference) => [reference.id, reference]),
    );

    return resources.map((resource) => {
      const reference = referencesById.get(resource.credentialReferenceId);

      if (!reference) {
        throw new Error(
          `Credential reference is missing for resource ${resource.code}`,
        );
      }

      return this.toSummary(resource, reference);
    });
  }

  async listCredentialReferences(): Promise<CredentialReferenceSummary[]> {
    const references = await this.dataSource
      .getRepository(CredentialReference)
      .find({ where: { active: true }, order: { label: 'ASC' } });

    return references.map(({ id, label }) => ({ id, label }));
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
      const credentialRepository =
        entityManager.getRepository(CredentialReference);
      const existing = await repository.findOneBy({ code: input.code });

      if (existing) {
        throw new ConflictException('Ресурс с таким кодом уже существует');
      }

      const credentialReference = await credentialRepository.findOneBy({
        id: input.credentialReferenceId,
        active: true,
      });

      if (!credentialReference) {
        throw new BadRequestException(
          'Выбранная служебная учётная запись недоступна',
        );
      }

      const resource = repository.create({
        code: input.code,
        name: input.name.trim(),
        description: input.description?.trim() || null,
        vaultMount: credentialReference.vaultMount,
        vaultPath: credentialReference.vaultPath,
        credentialReferenceId: credentialReference.id,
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

      return this.toSummary(saved, credentialReference);
    });
  }

  async update(
    code: string,
    input: UpdateResourceDto,
    context: AdministrationContext,
  ): Promise<ResourceAdministrationSummary> {
    const updated = await this.dataSource.transaction(async (entityManager) => {
      const repository = entityManager.getRepository(Resource);
      const credentialRepository =
        entityManager.getRepository(CredentialReference);
      const resource = await repository.findOneBy({ code });

      if (!resource) {
        throw new NotFoundException('Ресурс не найден');
      }

      const runningRotation = await entityManager
        .getRepository(CredentialRotationJob)
        .findOneBy({ resourceId: resource.id, status: 'RUNNING' });

      if (runningRotation) {
        throw new ConflictException(
          'Параметры ресурса нельзя менять во время ротации',
        );
      }

      if (input.name !== undefined) {
        resource.name = input.name.trim();
      }

      if (input.description !== undefined) {
        resource.description = input.description.trim() || null;
      }

      let credentialReference = await credentialRepository.findOneBy({
        id: resource.credentialReferenceId,
      });

      if (input.credentialReferenceId !== undefined) {
        credentialReference = await credentialRepository.findOneBy({
          id: input.credentialReferenceId,
          active: true,
        });

        if (!credentialReference) {
          throw new BadRequestException(
            'Выбранная служебная учётная запись недоступна',
          );
        }

        resource.credentialReferenceId = credentialReference.id;
        resource.vaultMount = credentialReference.vaultMount;
        resource.vaultPath = credentialReference.vaultPath;
      }

      if (!credentialReference) {
        throw new Error(`Credential reference is missing for ${resource.code}`);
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

      return this.toSummary(saved, credentialReference);
    });

    if (!updated.active) {
      await this.accessSessionService.closeResourceSessions(updated.code);
    }

    return updated;
  }

  private toSummary(
    resource: Resource,
    credentialReference: CredentialReference,
  ): ResourceAdministrationSummary {
    return {
      code: resource.code,
      name: resource.name,
      description: resource.description,
      credentialReference: {
        id: credentialReference.id,
        label: credentialReference.label,
      },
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
