import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';

import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DataSource, In } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { AccessSessionService } from '../access/access-session.service';
import { DemoResourceDependencyAdapterService } from '../access/demo-resource-dependency-adapter.service';
import {
  asConnectorType,
  CONNECTOR_CONTRACTS,
  ConnectorType,
} from '../access/resource-connector-contract';
import { TargetMtlsHttpService } from '../access/target-mtls-http.service';
import {
  ConnectorProfileRegistryService,
  ConnectorProfileSummary,
} from '../access/connector-profile-registry.service';
import { LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import { CredentialReference } from '../resources/credential-reference.entity';
import { ManagedAccountDependency } from '../resources/managed-account-dependency.entity';
import { CreateResourceDto } from './dto/create-resource.dto';
import { UpdateResourceDto } from './dto/update-resource.dto';
import { CredentialRotationJob } from './credential-rotation.entity';
import { UpdateManagedAccountLifecycleDto } from './dto/update-managed-account-lifecycle.dto';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

const ACCESS_WEEKDAYS = [
  'Monday',
  'Tuesday',
  'Wednesday',
  'Thursday',
  'Friday',
  'Saturday',
  'Sunday',
] as const;

// Kept only for backward-compatible persistence. IP ranges are not evaluated.
const DEFAULT_ACCESS_CIDRS = ['0.0.0.0/0', '::/0'];

const DEFAULT_ACCESS_WEEKDAYS = ACCESS_WEEKDAYS.slice(0, 5);

export interface ResourceAdministrationSummary {
  code: string;
  name: string;
  description: string | null;
  credentialReference: {
    id: string;
    label: string;
    ownerUsername: string | null;
    accountType?: string;
  };
  credentialReferences: Array<{
    id: string;
    label: string;
    ownerUsername: string | null;
    accountType?: string;
  }>;
  allowedAction: string;
  connectorType: string;
  connectorProfileCode: string;
  connectorConfig: Record<string, unknown>;
  targetUrl: string | null;
  sessionTtlSeconds: number;
  approvalRequired: boolean;
  criticalResource: boolean;
  approvalPolicyLocked: boolean;
  approvalTtlSeconds: number;
  active: boolean;
  accessAllowedCidrs: string[];
  accessTimezone: string;
  accessStartHour: number;
  accessEndHour: number;
  accessAllowedWeekdays: string[];
  createdAt: Date;
  updatedAt: Date;
}

export interface CredentialReferenceSummary {
  id: string;
  label: string;
  ownerUsername?: string | null;
  accountType?: string;
  dependencyMode?: string;
  rotationEnabled?: boolean;
  rotationIntervalSeconds?: number;
  lastRotationAt?: Date | null;
  nextRotationAt?: Date | null;
  lastVerifiedAt?: Date | null;
  verificationStatus?: string;
  verificationError?: string | null;
  dependencies?: Array<{
    id: string;
    dependencyType: string;
    target: string;
    enabled: boolean;
    verificationStatus: string;
  }>;
}

export interface ResourceTargetAnalysis {
  targetUrl: string;
  connectorType: ConnectorType;
  connectorLabel: string;
  suggestedConnectorType: ConnectorType;
  suggestedConnectorLabel: string;
  credentialReferences: CredentialReferenceSummary[];
}

@Injectable()
export class ResourceAdministrationService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
    private readonly configService: ConfigService,
    private readonly accessSessionService: AccessSessionService,
    private readonly targetMtlsHttpService: TargetMtlsHttpService,
    private readonly demoDependencyAdapter: DemoResourceDependencyAdapterService,
    private readonly connectorProfileRegistry: ConnectorProfileRegistryService,
  ) {}

  listConnectorProfiles(): ConnectorProfileSummary[] {
    return this.connectorProfileRegistry.list();
  }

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

      const compatibleReferences = credentialReferences.filter(
        (candidate) =>
          candidate.active &&
          candidate.connectorType === resource.connectorType &&
          this.normalizeOptionalTarget(candidate.targetUrl) ===
            this.normalizeOptionalTarget(resource.targetUrl) &&
          this.isAssignableCredentialReference(resource, candidate),
      );

      return this.toSummary(resource, reference, compatibleReferences);
    });
  }

  async listCredentialReferences(): Promise<CredentialReferenceSummary[]> {
    const [references, dependencies] = await Promise.all([
      this.dataSource
        .getRepository(CredentialReference)
        .find({ where: { active: true }, order: { label: 'ASC' } }),
      this.dataSource.getRepository(ManagedAccountDependency).find({
        order: { target: 'ASC' },
      }),
    ]);

    return references.map((reference) => {
      if (reference.accountType === undefined) {
        return {
          id: reference.id,
          label: reference.label,
          ownerUsername: reference.ownerUsername ?? null,
        };
      }

      return {
        id: reference.id,
        label: reference.label,
        ownerUsername: reference.ownerUsername ?? null,
        accountType: reference.accountType,
        dependencyMode: reference.dependencyMode,
        rotationEnabled: reference.rotationEnabled,
        rotationIntervalSeconds: reference.rotationIntervalSeconds,
        lastRotationAt: reference.lastRotationAt,
        nextRotationAt: reference.nextRotationAt,
        lastVerifiedAt: reference.lastVerifiedAt,
        verificationStatus: reference.verificationStatus,
        verificationError: reference.verificationError,
        dependencies: dependencies
          .filter((item) => item.credentialReferenceId === reference.id)
          .map((item) => ({
            id: item.id,
            dependencyType: item.dependencyType,
            target: item.target,
            enabled: item.enabled,
            verificationStatus: item.verificationStatus,
          })),
      };
    });
  }

  async updateManagedAccountLifecycle(
    id: string,
    input: UpdateManagedAccountLifecycleDto,
    context: AdministrationContext,
  ): Promise<CredentialReferenceSummary> {
    const normalizedDependencies = input.dependencies.map((dependency) => ({
      dependencyType: dependency.dependencyType.trim(),
      target: dependency.target.trim(),
      enabled: dependency.enabled ?? true,
    }));

    for (const dependency of normalizedDependencies) {
      if (!this.demoDependencyAdapter.supports(dependency.dependencyType)) {
        throw new BadRequestException(
          'Тип адаптера зависимости не поддерживается',
        );
      }

      try {
        this.demoDependencyAdapter.validateTarget(dependency.target);
      } catch {
        throw new BadRequestException(
          'Цель зависимости должна быть разрешённым HTTPS URL вида /dependencies/<name>/',
        );
      }
    }
    const uniqueDependencies = new Set(
      normalizedDependencies.map(
        (dependency) =>
          `${dependency.dependencyType}\u0000${dependency.target}`,
      ),
    );

    if (uniqueDependencies.size !== normalizedDependencies.length) {
      throw new BadRequestException('Реестр зависимостей содержит дубликаты');
    }

    if (
      input.accountType === 'SERVICE_DEPENDENT' &&
      input.rotationEnabled &&
      (input.dependencyMode !== 'REGISTERED' ||
        !normalizedDependencies.some((dependency) => dependency.enabled))
    ) {
      throw new BadRequestException(
        'Автоматическая ротация зависимой учётной записи требует зарегистрированных зависимостей',
      );
    }

    if (input.accountType === 'EMERGENCY' && input.rotationEnabled) {
      throw new BadRequestException(
        'Для аварийной учётной записи автоматическая ротация запрещена',
      );
    }

    await this.dataSource.transaction(async (entityManager) => {
      const referenceRepository =
        entityManager.getRepository(CredentialReference);
      const dependencyRepository = entityManager.getRepository(
        ManagedAccountDependency,
      );
      const reference = await referenceRepository.findOneBy({
        id,
        active: true,
      });

      if (!reference) {
        throw new NotFoundException('Служебная учётная запись не найдена');
      }

      reference.accountType = input.accountType;
      reference.dependencyMode = input.dependencyMode;
      reference.rotationEnabled = input.rotationEnabled;
      reference.rotationIntervalSeconds = input.rotationIntervalSeconds;
      reference.nextRotationAt = input.rotationEnabled
        ? new Date(Date.now() + input.rotationIntervalSeconds * 1000)
        : null;
      await referenceRepository.save(reference);

      await dependencyRepository.delete({ credentialReferenceId: id });
      if (normalizedDependencies.length > 0) {
        await dependencyRepository.save(
          normalizedDependencies.map((dependency) =>
            dependencyRepository.create({
              id: randomUUID(),
              credentialReferenceId: id,
              ...dependency,
              lastVerifiedAt: null,
              verificationStatus: 'UNKNOWN',
              verificationError: null,
            }),
          ),
        );
      }

      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'MANAGED_ACCOUNT_LIFECYCLE_UPDATED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'update_managed_account_lifecycle',
          objectTypeCode: 'SECRET_RESOURCE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: reference.label,
          ipAddress: context.ipAddress,
          message: `Тип: ${input.accountType}; ротация: ${input.rotationEnabled ? 'включена' : 'выключена'}`,
        },
        entityManager,
      );
    });

    const summaries = await this.listCredentialReferences();
    return summaries.find((reference) => reference.id === id)!;
  }

  async analyzeTarget(
    target: string,
    connectorType?: ConnectorType,
  ): Promise<ResourceTargetAnalysis> {
    const normalizedTarget = this.normalizeTargetUrl(target);
    const preliminaryConnectorType =
      connectorType ??
      (new URL(normalizedTarget).protocol === 'postgresql:'
        ? 'postgres_broker'
        : new URL(normalizedTarget).protocol === 'ssh:'
          ? 'ssh_broker'
          : 'http_basic');
    this.requireAllowedTarget(normalizedTarget, preliminaryConnectorType);
    const [references, resources] = await Promise.all([
      this.dataSource.getRepository(CredentialReference).find({
        where: { active: true },
        order: { label: 'ASC' },
      }),
      this.dataSource.getRepository(Resource).find(),
    ]);
    const profiles = new Map<
      string,
      Array<{ connectorType: ConnectorType; targetUrl: string }>
    >();

    for (const reference of references) {
      const connectorType = asConnectorType(reference.connectorType);

      if (connectorType && reference.targetUrl) {
        profiles.set(reference.id, [
          {
            connectorType,
            targetUrl: this.normalizeTargetUrl(reference.targetUrl),
          },
        ]);
      }
    }

    for (const resource of resources) {
      const connectorType = asConnectorType(resource.connectorType);

      if (!connectorType || !resource.targetUrl) {
        continue;
      }

      const profile = {
        connectorType,
        targetUrl: this.normalizeTargetUrl(resource.targetUrl),
      };
      const existing = profiles.get(resource.credentialReferenceId) ?? [];

      if (
        !existing.some(
          (item) =>
            item.connectorType === profile.connectorType &&
            item.targetUrl === profile.targetUrl,
        )
      ) {
        existing.push(profile);
      }

      profiles.set(resource.credentialReferenceId, existing);
    }

    const registeredConnectors = new Set<ConnectorType>();

    for (const profile of profiles.values()) {
      for (const item of profile) {
        if (item.targetUrl === normalizedTarget) {
          registeredConnectors.add(item.connectorType);
        }
      }
    }

    if (registeredConnectors.size > 1) {
      throw new ConflictException(
        'Для URL зарегистрированы несовместимые типы подключения',
      );
    }

    const registeredConnector = [...registeredConnectors][0];
    if (
      registeredConnector &&
      connectorType &&
      registeredConnector !== connectorType
    ) {
      throw new ConflictException(
        'Выбранный тип ресурса не соответствует зарегистрированным учётным записям URL',
      );
    }
    const detectedConnectorType =
      registeredConnector ?? (await this.detectConnector(normalizedTarget));
    const resolvedConnectorType = connectorType ?? detectedConnectorType;
    this.requireAllowedTarget(normalizedTarget, resolvedConnectorType);
    const credentialReferences = references
      .filter((reference) =>
        (profiles.get(reference.id) ?? []).some(
          (profile) =>
            profile.connectorType === resolvedConnectorType &&
            profile.targetUrl === normalizedTarget,
        ),
      )
      .map(({ id, label }) => ({ id, label }));

    return {
      targetUrl: normalizedTarget,
      connectorType: resolvedConnectorType,
      connectorLabel: this.connectorLabel(resolvedConnectorType),
      suggestedConnectorType: detectedConnectorType,
      suggestedConnectorLabel: this.connectorLabel(detectedConnectorType),
      credentialReferences,
    };
  }

  async create(
    input: CreateResourceDto,
    context: AdministrationContext,
  ): Promise<ResourceAdministrationSummary> {
    const sessionTtlSeconds = this.normalizeSessionTtlSeconds(
      input.sessionTtlSeconds ?? 300,
    );
    const profile = this.connectorProfileRegistry.normalize(
      input.connectorProfileCode,
      input.connectorType,
      input.connectorConfig,
    );
    const targetAnalysis = await this.analyzeTarget(
      input.targetUrl,
      input.connectorType,
    );

    if (
      !targetAnalysis.credentialReferences.some(
        (reference) => reference.id === input.credentialReferenceId,
      )
    ) {
      throw new BadRequestException(
        'Служебная учётная запись не предназначена для указанного URL',
      );
    }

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

      const criticalResource =
        input.criticalResource === true ||
        credentialReference.accountType === 'INTERACTIVE_ADMIN' ||
        credentialReference.accountType === 'EMERGENCY';
      const resource = repository.create({
        code: input.code,
        name: input.name.trim(),
        description: input.description?.trim() || null,
        vaultMount: credentialReference.vaultMount,
        vaultPath: credentialReference.vaultPath,
        credentialReferenceId: credentialReference.id,
        allowedAction: input.allowedAction ?? 'open_session',
        connectorType: targetAnalysis.connectorType,
        connectorProfileCode: profile.profileCode,
        connectorConfig: profile.config,
        targetUrl: targetAnalysis.targetUrl,
        sessionTtlSeconds,
        approvalRequired: criticalResource
          ? true
          : (input.approvalRequired ?? false),
        criticalResource,
        approvalPolicyLocked: criticalResource,
        approvalTtlSeconds: input.approvalTtlSeconds ?? 60,
        active: input.active ?? true,
        accessAllowedCidrs: this.normalizeAllowedCidrs(
          input.accessAllowedCidrs ?? DEFAULT_ACCESS_CIDRS,
        ),
        accessTimezone: this.normalizeTimezone(
          input.accessTimezone ?? 'Europe/Moscow',
        ),
        accessStartHour: this.normalizeStartHour(input.accessStartHour ?? 8),
        accessEndHour: this.normalizeEndHour(input.accessEndHour ?? 23),
        accessAllowedWeekdays: this.normalizeAllowedWeekdays(
          input.accessAllowedWeekdays ?? DEFAULT_ACCESS_WEEKDAYS,
        ),
      });
      this.requireValidAccessWindow(
        resource.accessStartHour,
        resource.accessEndHour,
      );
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
    const current = await this.dataSource
      .getRepository(Resource)
      .findOneBy({ code });

    if (!current) {
      throw new NotFoundException('Ресурс не найден');
    }

    const explicitlySelectedProfile = input.connectorProfileCode
      ? this.connectorProfileRegistry.get(input.connectorProfileCode)
      : undefined;
    const requestedConnectorType =
      input.connectorType ??
      asConnectorType(current.connectorType) ??
      explicitlySelectedProfile?.connectorType;

    if (!requestedConnectorType) {
      throw new BadRequestException('Тип коннектора ресурса не поддерживается');
    }

    if (
      input.connectorType &&
      explicitlySelectedProfile &&
      !explicitlySelectedProfile.supportedConnectorTypes.includes(
        input.connectorType,
      )
    ) {
      throw new BadRequestException(
        'Профиль коннектора не соответствует выбранному типу ресурса',
      );
    }

    const connectorChanged = requestedConnectorType !== current.connectorType;
    const profileChanged =
      input.connectorProfileCode !== undefined &&
      input.connectorProfileCode !== current.connectorProfileCode;
    const normalizedProfile = this.connectorProfileRegistry.normalize(
      input.connectorProfileCode ??
        (connectorChanged
          ? undefined
          : (current.connectorProfileCode ?? undefined)),
      requestedConnectorType,
      input.connectorConfig ??
        (connectorChanged || profileChanged ? {} : current.connectorConfig),
    );
    let targetAnalysis: ResourceTargetAnalysis | undefined;
    const sessionConfigurationChanged =
      input.credentialReferenceId !== undefined ||
      input.connectorType !== undefined ||
      input.connectorProfileCode !== undefined ||
      input.connectorConfig !== undefined ||
      input.targetUrl !== undefined ||
      input.sessionTtlSeconds !== undefined ||
      input.approvalRequired !== undefined ||
      input.accessAllowedCidrs !== undefined ||
      input.accessTimezone !== undefined ||
      input.accessStartHour !== undefined ||
      input.accessEndHour !== undefined ||
      input.accessAllowedWeekdays !== undefined;

    if (
      input.targetUrl !== undefined ||
      input.connectorType !== undefined ||
      input.credentialReferenceId !== undefined ||
      input.connectorProfileCode !== undefined ||
      input.connectorConfig !== undefined
    ) {
      targetAnalysis = await this.analyzeTarget(
        input.targetUrl ?? current.targetUrl ?? '',
        requestedConnectorType,
      );

      const selectedReferenceId =
        input.credentialReferenceId ?? current.credentialReferenceId;

      if (
        !targetAnalysis.credentialReferences.some(
          (reference) => reference.id === selectedReferenceId,
        )
      ) {
        throw new BadRequestException(
          'Служебная учётная запись не предназначена для указанного URL',
        );
      }
    }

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
        .findOneBy({
          credentialReferenceId: resource.credentialReferenceId,
          status: In([
            'RUNNING',
            'RECOVERY_REQUIRED',
            'MANUAL_RECOVERY_REQUIRED',
          ]),
        });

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

      const selectedCredentialRequiresCriticalResource =
        credentialReference.accountType === 'INTERACTIVE_ADMIN' ||
        credentialReference.accountType === 'EMERGENCY';
      if (
        selectedCredentialRequiresCriticalResource &&
        !resource.criticalResource
      ) {
        throw new ConflictException(
          'Тип ресурса нельзя изменить после создания. Для привилегированной учётной записи создайте новый критический ресурс',
        );
      }

      if (resource.criticalResource) {
        resource.approvalRequired = true;
        resource.approvalPolicyLocked = true;
      }

      if (input.allowedAction !== undefined) {
        resource.allowedAction = input.allowedAction;
      }

      if (targetAnalysis) {
        resource.connectorType = targetAnalysis.connectorType;
        resource.targetUrl = targetAnalysis.targetUrl;
      }
      resource.connectorProfileCode = normalizedProfile.profileCode;
      resource.connectorConfig = normalizedProfile.config;

      if (input.sessionTtlSeconds !== undefined) {
        resource.sessionTtlSeconds = this.normalizeSessionTtlSeconds(
          input.sessionTtlSeconds,
        );
      }

      if (input.approvalRequired !== undefined) {
        if (resource.criticalResource && !input.approvalRequired) {
          throw new ConflictException(
            'Для критического ресурса обязательное согласование нельзя отключить',
          );
        }
        if (
          resource.approvalPolicyLocked &&
          input.approvalRequired !== resource.approvalRequired
        ) {
          throw new ConflictException(
            'Политика согласования критического ресурса заблокирована; создайте отдельную заявку на изменение политики',
          );
        }
        resource.approvalRequired = input.approvalRequired;
      }

      if (input.approvalTtlSeconds !== undefined) {
        resource.approvalTtlSeconds = input.approvalTtlSeconds;
      }

      if (input.active !== undefined) {
        resource.active = input.active;
      }

      if (input.accessAllowedCidrs !== undefined) {
        resource.accessAllowedCidrs = this.normalizeAllowedCidrs(
          input.accessAllowedCidrs,
        );
      }

      if (input.accessTimezone !== undefined) {
        resource.accessTimezone = this.normalizeTimezone(input.accessTimezone);
      }

      if (input.accessStartHour !== undefined) {
        resource.accessStartHour = this.normalizeStartHour(
          input.accessStartHour,
        );
      }

      if (input.accessEndHour !== undefined) {
        resource.accessEndHour = this.normalizeEndHour(input.accessEndHour);
      }

      if (input.accessAllowedWeekdays !== undefined) {
        resource.accessAllowedWeekdays = this.normalizeAllowedWeekdays(
          input.accessAllowedWeekdays,
        );
      }

      this.requireValidAccessWindow(
        resource.accessStartHour ?? 0,
        resource.accessEndHour ?? 24,
      );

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

    if (!updated.active || sessionConfigurationChanged) {
      await this.accessSessionService.closeResourceSessions(updated.code);
    }

    return updated;
  }

  private toSummary(
    resource: Resource,
    credentialReference: CredentialReference,
    compatibleReferences: CredentialReference[] = [credentialReference],
  ): ResourceAdministrationSummary {
    return {
      code: resource.code,
      name: resource.name,
      description: resource.description,
      credentialReference: {
        id: credentialReference.id,
        label: credentialReference.label,
        ownerUsername: credentialReference.ownerUsername ?? null,
        accountType: credentialReference.accountType,
      },
      credentialReferences: compatibleReferences
        .map((reference) => ({
          id: reference.id,
          label: reference.label,
          ownerUsername: reference.ownerUsername ?? null,
          accountType: reference.accountType,
        }))
        .sort((left, right) => left.label.localeCompare(right.label, 'ru')),
      allowedAction: resource.allowedAction,
      connectorType: resource.connectorType,
      connectorProfileCode:
        resource.connectorProfileCode ??
        this.connectorProfileRegistry.defaultCode(
          asConnectorType(resource.connectorType) ?? 'http_basic',
        ),
      connectorConfig: resource.connectorConfig ?? {},
      targetUrl: resource.targetUrl,
      sessionTtlSeconds: resource.sessionTtlSeconds,
      approvalRequired: resource.approvalRequired,
      criticalResource: resource.criticalResource ?? false,
      approvalPolicyLocked: resource.approvalPolicyLocked ?? false,
      approvalTtlSeconds: resource.approvalTtlSeconds,
      active: resource.active,
      accessAllowedCidrs: resource.accessAllowedCidrs ?? ['0.0.0.0/0', '::/0'],
      accessTimezone: resource.accessTimezone ?? 'Europe/Moscow',
      accessStartHour: resource.accessStartHour ?? 0,
      accessEndHour: resource.accessEndHour ?? 24,
      accessAllowedWeekdays: resource.accessAllowedWeekdays ?? [
        ...ACCESS_WEEKDAYS,
      ],
      createdAt: resource.createdAt,
      updatedAt: resource.updatedAt,
    };
  }

  private isAssignableCredentialReference(
    resource: Resource,
    reference: CredentialReference,
  ): boolean {
    if (reference.id === resource.credentialReferenceId) {
      return true;
    }

    if (
      this.requiresPersonalCredential(resource.connectorType) &&
      reference.ownerUsername?.trim()
    ) {
      return true;
    }

    if (resource.criticalResource) {
      return (
        reference.accountType === 'INTERACTIVE_ADMIN' ||
        reference.accountType === 'EMERGENCY'
      );
    }

    if (
      reference.accountType === 'INTERACTIVE_ADMIN' ||
      reference.accountType === 'EMERGENCY'
    ) {
      return false;
    }

    return true;
  }

  private requiresPersonalCredential(connectorType: string): boolean {
    return (
      connectorType === 'postgres_broker' || connectorType === 'ssh_broker'
    );
  }

  private normalizeOptionalTarget(targetUrl: string | null): string {
    return targetUrl ? this.normalizeTargetUrl(targetUrl) : '';
  }

  private normalizeAllowedCidrs(values: string[]): string[] {
    const normalized = [...new Set(values.map((value) => value.trim()))].filter(
      Boolean,
    );

    if (normalized.length === 0) {
      throw new BadRequestException(
        'Укажите хотя бы одну разрешённую IP-подсеть в формате CIDR',
      );
    }

    for (const cidr of normalized) {
      const separatorIndex = cidr.lastIndexOf('/');
      const address = cidr.slice(0, separatorIndex);
      const prefix = Number(cidr.slice(separatorIndex + 1));
      const version = separatorIndex > 0 ? isIP(address) : 0;
      const maxPrefix = version === 4 ? 32 : version === 6 ? 128 : -1;

      if (
        maxPrefix < 0 ||
        !Number.isInteger(prefix) ||
        prefix < 0 ||
        prefix > maxPrefix
      ) {
        throw new BadRequestException(`Некорректная IP-подсеть: ${cidr}`);
      }
    }

    return normalized;
  }

  private normalizeSessionTtlSeconds(value: number): number {
    if (!Number.isInteger(value) || value < 0 || value > 86_400) {
      throw new BadRequestException(
        'TTL сессии должен быть равен 0 либо находиться в диапазоне от 60 до 86400 секунд',
      );
    }

    if (value !== 0 && value < 60) {
      throw new BadRequestException(
        'Минимальный ограниченный TTL сессии — 60 секунд',
      );
    }

    return value;
  }

  private normalizeTimezone(value: string): string {
    const normalized = value.trim();

    try {
      new Intl.DateTimeFormat('en-US', { timeZone: normalized }).format(
        new Date(),
      );
    } catch {
      throw new BadRequestException(
        'Укажите корректный часовой пояс IANA, например Europe/Moscow',
      );
    }

    return normalized;
  }

  private normalizeStartHour(value: number): number {
    if (!Number.isInteger(value) || value < 0 || value > 23) {
      throw new BadRequestException('Начальный час должен быть от 0 до 23');
    }

    return value;
  }

  private normalizeEndHour(value: number): number {
    if (!Number.isInteger(value) || value < 1 || value > 24) {
      throw new BadRequestException('Конечный час должен быть от 1 до 24');
    }

    return value;
  }

  private normalizeAllowedWeekdays(values: string[]): string[] {
    const allowed = new Set<string>(ACCESS_WEEKDAYS);
    const normalized = [...new Set(values)];

    if (
      normalized.length === 0 ||
      normalized.some((weekday) => !allowed.has(weekday))
    ) {
      throw new BadRequestException('Выберите хотя бы один допустимый день');
    }

    return normalized;
  }

  private requireValidAccessWindow(startHour: number, endHour: number): void {
    if (startHour === endHour) {
      throw new BadRequestException(
        'Начальный и конечный час доступа не должны совпадать',
      );
    }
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
      const database = decodeURIComponent(
        url.pathname.replace(/^\/+|\/+$/g, ''),
      );
      const authority = `${url.hostname.toLowerCase()}:${url.port || '5432'}`;
      const loopback = ['127.0.0.1', 'localhost', '::1'].includes(
        url.hostname.toLowerCase(),
      );
      const allowedTargets = this.allowedTargetAuthorities();
      const pamHostname = this.configService
        .get<string>('PGHOST')
        ?.trim()
        .toLowerCase();
      const configuredPamPort = Number(
        this.configService.get<string>('PGPORT') ?? 5432,
      );
      const isPamDatabaseEndpoint =
        Boolean(pamHostname) &&
        Number.isInteger(configuredPamPort) &&
        authority === `${pamHostname}:${configuredPamPort}`;

      if (
        url.protocol !== 'postgresql:' ||
        isPamDatabaseEndpoint ||
        (!loopback && !allowedTargets.has(authority)) ||
        url.username ||
        url.password ||
        database !== 'protected_resource_demo'
      ) {
        throw new BadRequestException(
          'PostgreSQL broker target must be the credential-free demonstration database from ACCESS_TARGET_ALLOWLIST',
        );
      }

      return;
    }

    if (connectorType === 'ssh_broker') {
      const authority = `${url.hostname.toLowerCase()}:${url.port || '22'}`;
      const loopback = ['127.0.0.1', 'localhost', '::1'].includes(
        url.hostname.toLowerCase(),
      );
      const allowedTargets = this.allowedTargetAuthorities();

      if (
        url.protocol !== 'ssh:' ||
        url.username ||
        url.password ||
        (!loopback && !allowedTargets.has(authority)) ||
        (url.pathname !== '' && url.pathname !== '/') ||
        url.search
      ) {
        throw new BadRequestException(
          'SSH broker target must be a credential-free ssh://host:port endpoint from ACCESS_TARGET_ALLOWLIST',
        );
      }

      return;
    }

    if (connectorType === 'mail_broker') {
      if (
        url.protocol !== 'https:' ||
        url.hostname.toLowerCase() !== 'graph.microsoft.com' ||
        url.port ||
        url.username ||
        url.password ||
        url.pathname.replace(/\/+$/, '') !== '/v1.0' ||
        url.search
      ) {
        throw new BadRequestException(
          'Outlook mail broker target must be exactly https://graph.microsoft.com/v1.0/',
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
    const allowedTargets = this.allowedTargetAuthorities();

    if (!allowedTargets.has(authority)) {
      throw new BadRequestException(
        'Целевой URL отсутствует в ACCESS_TARGET_ALLOWLIST',
      );
    }
  }

  private allowedTargetAuthorities(): Set<string> {
    return new Set(
      (this.configService.get<string>('ACCESS_TARGET_ALLOWLIST') ?? '')
        .split(',')
        .map((value) => value.trim().toLowerCase())
        .filter(Boolean),
    );
  }

  private async detectConnector(target: string): Promise<ConnectorType> {
    const url = new URL(target);

    if (url.protocol === 'postgresql:') {
      this.requireAllowedTarget(target, 'postgres_broker');
      return 'postgres_broker';
    }

    if (url.protocol === 'ssh:') {
      this.requireAllowedTarget(target, 'ssh_broker');
      return 'ssh_broker';
    }

    this.requireAllowedTarget(target, 'http_basic');

    const manifestCandidates = [
      new URL('.well-known/pam-resource', this.ensureDirectoryUrl(url)),
      new URL('/.well-known/pam-resource', url.origin),
    ];

    for (const candidate of manifestCandidates) {
      const manifest = await this.probeJson(candidate);
      const connectorType = asConnectorType(manifest?.connectorType);

      if (
        connectorType &&
        connectorType !== 'postgres_broker' &&
        connectorType !== 'ssh_broker' &&
        connectorType !== 'mail_broker'
      ) {
        return connectorType;
      }
    }

    const grafanaHealth = await this.probeJson(
      new URL('api/health', this.ensureDirectoryUrl(url)),
    );

    if (
      typeof grafanaHealth?.database === 'string' &&
      typeof grafanaHealth?.version === 'string'
    ) {
      return 'grafana_basic_proxy';
    }

    const demoHealth = await this.probeJson(new URL('/health', url.origin));

    if (
      demoHealth?.sessionMode === 'cookie' &&
      demoHealth?.credentialRotation === true
    ) {
      return 'demo_cookie_proxy';
    }

    return 'http_basic';
  }

  private async probeJson(
    target: URL,
  ): Promise<Record<string, unknown> | null> {
    try {
      const response = await this.targetMtlsHttpService.request<unknown>(
        target,
        {
          method: 'GET',
          headers: { accept: 'application/json' },
          responseType: 'json',
          timeout: 2500,
          maxContentLength: 64 * 1024,
          validateStatus: (status) => status >= 200 && status < 400,
        },
      );

      if (
        typeof response.data === 'object' &&
        response.data !== null &&
        !Array.isArray(response.data)
      ) {
        return response.data as Record<string, unknown>;
      }
    } catch {
      // Discovery is best-effort. Saving still requires a registered account
      // whose connector profile exactly matches this target URL.
    }

    return null;
  }

  private normalizeTargetUrl(target: string): string {
    let url: URL;

    try {
      url = new URL(target);
    } catch {
      throw new BadRequestException('Указан некорректный целевой URL');
    }

    url.hash = '';

    if (url.pathname !== '/') {
      url.pathname = `${url.pathname.replace(/\/+$/, '')}/`;
    }

    return url.toString();
  }

  private ensureDirectoryUrl(url: URL): URL {
    const directoryUrl = new URL(url.toString());

    if (!directoryUrl.pathname.endsWith('/')) {
      directoryUrl.pathname += '/';
    }

    return directoryUrl;
  }

  private connectorLabel(connectorType: ConnectorType): string {
    return CONNECTOR_CONTRACTS[connectorType].label;
  }
}
