import { isIP } from 'node:net';

import {
  BadRequestException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  OnModuleInit,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectRepository } from '@nestjs/typeorm';
import { In, Repository } from 'typeorm';

import {
  type OperationalHealthStatus,
  ResourceHealthStatus,
} from '../diagnostics/resource-health.entity';
import { Resource } from './resource.entity';
import { CredentialReference } from './credential-reference.entity';
import { UserResourceAccessPolicy } from './user-resource-access-policy.entity';

export interface ResourceSummary {
  code: string;
  name: string;
  description: string | null;
  allowedAction: string;
  connectorType: string;
  connectorProfileCode: string | null;
  targetUrl: string | null;
  credentialReferenceId: string;
  sessionTtlSeconds: number;
  approvalRequired: boolean;
  criticalResource: boolean;
  approvalTtlSeconds: number;
  active: boolean;
  accessAllowedCidrs: string[];
  accessTimezone: string;
  accessStartHour: number;
  accessEndHour: number;
  accessAllowedWeekdays: string[];
  availableNow?: boolean;
  operationalStatus?: OperationalHealthStatus;
  operationalMessage?: string;
  operationalCheckedAt?: string | null;
}

export interface ResourceOperationalHealthSummary {
  status: OperationalHealthStatus;
  message: string;
  checkedAt: string;
}

export interface UserAccessPolicyValues {
  allowedCidrs: string[];
  timezone: string;
  startHour: number;
  endHour: number;
  allowedWeekdays: string[];
}

export interface UserResourceAccessPolicyInput {
  resourceCode: string;
  credentialReferenceId?: string;
  accessPolicy?: UserAccessPolicyValues;
}

export interface UserResourceAssignmentValues {
  credentialReferenceId: string | null;
  accessPolicy: UserAccessPolicyValues;
}

export function defaultUserAccessPolicy(): UserAccessPolicyValues {
  const configuredCidrs = (
    process.env.DEFAULT_ACCESS_ALLOWED_CIDRS ??
    '127.0.0.0/8,::1/128,192.168.56.0/24'
  )
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  return {
    allowedCidrs: configuredCidrs,
    timezone: 'Europe/Moscow',
    startHour: 8,
    endHour: 23,
    allowedWeekdays: ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'],
  };
}

@Injectable()
export class ResourceService implements OnModuleInit {
  constructor(
    @InjectRepository(Resource)
    private readonly resourceRepository: Repository<Resource>,
    @InjectRepository(CredentialReference)
    private readonly credentialReferenceRepository: Repository<CredentialReference>,
    @InjectRepository(UserResourceAccessPolicy)
    private readonly userAccessPolicyRepository: Repository<UserResourceAccessPolicy>,
    @InjectRepository(ResourceHealthStatus)
    private readonly resourceHealthRepository: Repository<ResourceHealthStatus>,
    private readonly configService: ConfigService,
  ) {}

  async onModuleInit(): Promise<void> {
    const defaultResources: Array<Partial<Resource> & Pick<Resource, 'code'>> =
      [
        {
          code: 'test-app',
          name: 'Тестовое приложение',
          description:
            'Интерактивное приложение с серверной cookie-сессией для сотрудников',
          vaultMount:
            this.configService.get<string>('VAULT_SECRET_MOUNT') ?? 'secret',
          vaultPath:
            this.configService.get<string>('VAULT_SECRET_PATH') ?? 'test-app',
          allowedAction: 'open_session',
          connectorType: 'demo_cookie_proxy',
          connectorProfileCode: 'generic-json-cookie-v1',
          connectorConfig: {
            loginPath: 'api/login',
            verificationPath: 'api/me',
            logoutPath: 'api/logout',
            usernameField: 'username',
            passwordField: 'password',
            sessionCookieNames: ['demo_session'],
            allowedPathPrefixes: ['/'],
            allowedMethods: ['GET', 'HEAD', 'POST'],
          },
          targetUrl:
            this.configService.get<string>('DEMO_RESOURCE_TARGET_URL') ??
            'https://192.168.56.11:8443/test-app/',
          sessionTtlSeconds: 300,
          active: true,
        },
        {
          code: 'admin-panel',
          name: 'Административное демо-приложение',
          description:
            'Целевой демонстрационный ресурс для проверки доступа администратора; не является консолью управления Password Manager',
          vaultMount: 'secret',
          vaultPath: 'admin-panel',
          allowedAction: 'open_session',
          connectorType: 'demo_cookie_proxy',
          connectorProfileCode: 'generic-json-cookie-v1',
          connectorConfig: {
            loginPath: 'api/login',
            verificationPath: 'api/me',
            logoutPath: 'api/logout',
            usernameField: 'username',
            passwordField: 'password',
            sessionCookieNames: ['demo_session'],
            allowedPathPrefixes: ['/'],
            allowedMethods: ['GET', 'HEAD', 'POST'],
          },
          targetUrl:
            this.configService.get<string>('ADMIN_RESOURCE_TARGET_URL') ??
            'https://192.168.56.11:8443/admin-panel/',
          sessionTtlSeconds: 300,
          active: true,
        },
      ];

    for (const resource of defaultResources) {
      const exists = await this.resourceRepository.exists({
        where: { code: resource.code },
      });

      if (!exists) {
        const credentialReference =
          await this.credentialReferenceRepository.findOneBy({
            vaultMount: resource.vaultMount,
            vaultPath: resource.vaultPath,
            active: true,
          });

        if (!credentialReference) {
          throw new Error(
            `Credential reference is missing for default resource ${resource.code}`,
          );
        }

        resource.credentialReferenceId = credentialReference.id;
        await this.resourceRepository.save(resource);
      }
    }
  }

  async listActive(): Promise<ResourceSummary[]> {
    const resources = await this.resourceRepository.find({
      where: { active: true },
      order: { name: 'ASC' },
    });

    return resources.map((resource) => this.toSummary(resource));
  }

  async listAll(): Promise<ResourceSummary[]> {
    const resources = await this.resourceRepository.find({
      order: { name: 'ASC' },
    });

    return resources.map((resource) => this.toSummary(resource));
  }

  async listOperationalHealth(
    resourceCodes: string[],
  ): Promise<Map<string, ResourceOperationalHealthSummary>> {
    const normalizedCodes = [
      ...new Set(resourceCodes.map((code) => code.trim())),
    ].filter(Boolean);
    if (normalizedCodes.length === 0) return new Map();

    try {
      const statuses = await this.resourceHealthRepository.find({
        where: { resourceCode: In(normalizedCodes) },
      });
      return new Map(
        statuses.map((status) => [
          status.resourceCode,
          {
            status: status.status,
            message:
              status.safeMessage ??
              'Результат технической проверки отсутствует',
            checkedAt: status.checkedAt.toISOString(),
          },
        ]),
      );
    } catch {
      // A diagnostics storage outage must not make the authorized resource
      // catalog unavailable. Callers show UNKNOWN until storage recovers.
      return new Map();
    }
  }

  private toSummary(resource: Resource): ResourceSummary {
    return {
      code: resource.code,
      name: resource.name,
      description: resource.description,
      allowedAction: resource.allowedAction,
      connectorType: resource.connectorType,
      connectorProfileCode: resource.connectorProfileCode,
      targetUrl: resource.targetUrl,
      credentialReferenceId: resource.credentialReferenceId,
      sessionTtlSeconds: resource.sessionTtlSeconds,
      approvalRequired: resource.approvalRequired,
      criticalResource: resource.criticalResource ?? false,
      approvalTtlSeconds: resource.approvalTtlSeconds,
      active: resource.active,
      accessAllowedCidrs: resource.accessAllowedCidrs,
      accessTimezone: resource.accessTimezone,
      accessStartHour: resource.accessStartHour,
      accessEndHour: resource.accessEndHour,
      accessAllowedWeekdays: resource.accessAllowedWeekdays,
    };
  }

  async findActiveByCode(code: string): Promise<Resource> {
    const resource = await this.resourceRepository.findOne({
      where: { code, active: true },
    });

    if (!resource) {
      throw new NotFoundException('Запрошенный ресурс не найден');
    }

    const credentialReference =
      await this.credentialReferenceRepository.findOneBy({
        id: resource.credentialReferenceId,
        active: true,
      });

    if (!credentialReference) {
      throw new NotFoundException(
        'Служебная учётная запись ресурса недоступна',
      );
    }

    resource.vaultMount = credentialReference.vaultMount;
    resource.vaultPath = credentialReference.vaultPath;

    return resource;
  }

  async findByCode(code: string): Promise<Resource> {
    const resource = await this.resourceRepository.findOneBy({ code });
    if (!resource) throw new NotFoundException('Запрошенный ресурс не найден');
    const credentialReference =
      await this.credentialReferenceRepository.findOneBy({
        id: resource.credentialReferenceId,
        active: true,
      });
    if (!credentialReference) {
      throw new NotFoundException(
        'Служебная учётная запись ресурса недоступна',
      );
    }
    resource.vaultMount = credentialReference.vaultMount;
    resource.vaultPath = credentialReference.vaultPath;
    return resource;
  }

  async findUserAccessPolicy(
    username: string,
    resourceCode: string,
  ): Promise<UserAccessPolicyValues | undefined> {
    const policy = await this.userAccessPolicyRepository.findOneBy({
      username: username.trim().toLowerCase(),
      resourceCode,
    });

    return policy ? this.toUserAccessPolicyValues(policy) : undefined;
  }

  async findUserCredentialReference(
    username: string,
    resourceCode: string,
  ): Promise<CredentialReference | undefined> {
    const normalizedUsername = username.trim().toLowerCase();
    const resource = await this.resourceRepository.findOneBy({
      code: resourceCode,
    });
    const policy = await this.userAccessPolicyRepository.findOneBy({
      username: normalizedUsername,
      resourceCode,
    });

    if (!policy?.credentialReferenceId) {
      if (this.requiresPersonalCredential(resource?.connectorType)) {
        throw new ForbiddenException(
          'Пользователю не назначена персональная учётная запись ресурса',
        );
      }
      return undefined;
    }

    const reference = await this.credentialReferenceRepository.findOneBy({
      id: policy.credentialReferenceId,
      active: true,
    });

    if (
      reference &&
      (reference.connectorType !== resource?.connectorType ||
        this.normalizeTarget(reference.targetUrl) !==
          this.normalizeTarget(resource?.targetUrl ?? null))
    ) {
      throw new ForbiddenException(
        'Назначенная учётная запись не относится к запрошенному ресурсу',
      );
    }

    if (
      reference &&
      this.requiresPersonalCredential(resource?.connectorType) &&
      reference.ownerUsername?.trim().toLowerCase() !== normalizedUsername
    ) {
      throw new ForbiddenException(
        'Пользователю назначена чужая учётная запись ресурса',
      );
    }

    return reference ?? undefined;
  }

  async listUserResourceAssignments(
    username: string,
  ): Promise<Map<string, UserResourceAssignmentValues>> {
    const policies = await this.userAccessPolicyRepository.findBy({
      username: username.trim().toLowerCase(),
    });

    return new Map(
      policies.map((policy) => [
        policy.resourceCode,
        {
          credentialReferenceId: policy.credentialReferenceId,
          accessPolicy: this.toUserAccessPolicyValues(policy),
        },
      ]),
    );
  }

  async listUserAccessPolicies(
    username: string,
  ): Promise<Map<string, UserAccessPolicyValues>> {
    const policies = await this.userAccessPolicyRepository.findBy({
      username: username.trim().toLowerCase(),
    });

    return new Map(
      policies.map((policy) => [
        policy.resourceCode,
        this.toUserAccessPolicyValues(policy),
      ]),
    );
  }

  async replaceUserAccessPolicies(
    username: string,
    assignments: UserResourceAccessPolicyInput[],
    resources: ResourceSummary[],
    assignedBy = 'system',
  ): Promise<Map<string, UserAccessPolicyValues>> {
    const normalizedUsername = username.trim().toLowerCase();
    const resourcesByCode = new Map(
      resources.map((resource) => [resource.code, resource]),
    );
    const activeReferences = await this.credentialReferenceRepository.findBy({
      active: true,
    });
    const referencesById = new Map(
      activeReferences.map((reference) => [reference.id, reference]),
    );
    const normalizedPolicies = assignments.map((assignment) => {
      const resource = resourcesByCode.get(assignment.resourceCode);

      if (!resource) {
        throw new NotFoundException(
          `Ресурс не найден: ${assignment.resourceCode}`,
        );
      }

      const requestedReferenceId =
        assignment.credentialReferenceId ?? resource.credentialReferenceId;
      const reference = referencesById.get(requestedReferenceId);

      if (!reference) {
        throw new NotFoundException('Выбранная учётная запись недоступна');
      }

      if (
        reference.connectorType !== resource.connectorType ||
        this.normalizeTarget(reference.targetUrl) !==
          this.normalizeTarget(resource.targetUrl)
      ) {
        throw new BadRequestException(
          'Учётная запись не относится к выбранному сервису',
        );
      }

      if (!this.isCredentialAssignableToResource(resource, reference)) {
        throw new BadRequestException(
          'Выбранная служебная учётная запись не может быть назначена пользователю этого ресурса',
        );
      }

      if (
        this.requiresPersonalCredential(resource.connectorType) &&
        reference.ownerUsername?.trim().toLowerCase() !== normalizedUsername
      ) {
        throw new BadRequestException(
          'Можно назначить только персональную учётную запись этого пользователя',
        );
      }

      return {
        resourceCode: resource.code,
        credentialReferenceId: reference.id,
        values: this.normalizeUserAccessPolicy(
          assignment.accessPolicy ?? defaultUserAccessPolicy(),
        ),
      };
    });

    await this.userAccessPolicyRepository.manager.transaction(
      async (manager) => {
        const repository = manager.getRepository(UserResourceAccessPolicy);
        const existing = await repository.findBy({
          username: normalizedUsername,
        });
        const existingByCode = new Map(
          existing.map((policy) => [policy.resourceCode, policy]),
        );
        const desiredCodes = normalizedPolicies.map(
          ({ resourceCode }) => resourceCode,
        );

        if (desiredCodes.length === 0) {
          await repository.delete({ username: normalizedUsername });
        } else {
          const removedCodes = existing
            .map((policy) => policy.resourceCode)
            .filter((code) => !desiredCodes.includes(code));
          if (removedCodes.length > 0) {
            await repository.delete({
              username: normalizedUsername,
              resourceCode: In(removedCodes),
            });
          }

          const now = new Date();
          await repository.save(
            normalizedPolicies.map(
              ({ resourceCode, credentialReferenceId, values }) => {
                const current = existingByCode.get(resourceCode);
                const changed =
                  !current ||
                  current.credentialReferenceId !== credentialReferenceId ||
                  JSON.stringify(this.toUserAccessPolicyValues(current)) !==
                    JSON.stringify(values);
                if (!current) {
                  return repository.create({
                    username: normalizedUsername,
                    resourceCode,
                    credentialReferenceId,
                    ...values,
                    assignedAt: now,
                    assignedBy,
                    lastReviewedAt: null,
                    lastReviewedBy: null,
                    reviewDueAt: new Date(
                      now.getTime() + 90 * 24 * 60 * 60 * 1000,
                    ),
                  });
                }
                if (changed) {
                  Object.assign(current, values, {
                    credentialReferenceId,
                    assignedAt: now,
                    assignedBy,
                    lastReviewedAt: null,
                    lastReviewedBy: null,
                    reviewDueAt: new Date(
                      now.getTime() + 90 * 24 * 60 * 60 * 1000,
                    ),
                  });
                }
                return current;
              },
            ),
          );
        }
      },
    );

    return new Map(
      normalizedPolicies.map(({ resourceCode, values }) => [
        resourceCode,
        values,
      ]),
    );
  }

  async deleteUserAccessPolicies(username: string): Promise<void> {
    await this.userAccessPolicyRepository.delete({
      username: username.trim().toLowerCase(),
    });
  }

  private toUserAccessPolicyValues(
    policy: UserResourceAccessPolicy,
  ): UserAccessPolicyValues {
    return {
      allowedCidrs: policy.allowedCidrs,
      timezone: policy.timezone,
      startHour: policy.startHour,
      endHour: policy.endHour,
      allowedWeekdays: policy.allowedWeekdays,
    };
  }

  private normalizeTarget(targetUrl: string | null): string {
    if (!targetUrl) return '';
    try {
      const target = new URL(targetUrl);
      const path = target.pathname.replace(/\/+$/, '') || '/';
      return `${target.protocol.toLowerCase()}//${target.host.toLowerCase()}${path}${target.search}`;
    } catch {
      return targetUrl.trim().replace(/\/+$/, '').toLowerCase();
    }
  }

  private isCredentialAssignableToResource(
    resource: ResourceSummary,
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

  private requiresPersonalCredential(connectorType?: string): boolean {
    return (
      connectorType === 'postgres_broker' || connectorType === 'ssh_broker'
    );
  }

  private normalizeUserAccessPolicy(
    input: UserAccessPolicyValues,
  ): UserAccessPolicyValues {
    const allowedCidrs = [
      ...new Set(input.allowedCidrs.map((value) => value.trim())),
    ].filter(Boolean);

    if (allowedCidrs.length === 0) {
      throw new BadRequestException(
        'Укажите хотя бы один разрешённый IP-адрес или подсеть',
      );
    }

    for (const cidr of allowedCidrs) {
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
        throw new BadRequestException(
          `Некорректный IP-адрес или подсеть: ${cidr}`,
        );
      }
    }

    const timezone = input.timezone.trim();

    try {
      new Intl.DateTimeFormat('en-US', { timeZone: timezone }).format(
        new Date(),
      );
    } catch {
      throw new BadRequestException('Некорректный часовой пояс IANA');
    }

    if (
      !Number.isInteger(input.startHour) ||
      input.startHour < 0 ||
      input.startHour > 23 ||
      !Number.isInteger(input.endHour) ||
      input.endHour < 1 ||
      input.endHour > 24 ||
      input.startHour === input.endHour
    ) {
      throw new BadRequestException('Некорректный интервал времени доступа');
    }

    const validWeekdays = new Set([
      'Monday',
      'Tuesday',
      'Wednesday',
      'Thursday',
      'Friday',
      'Saturday',
      'Sunday',
    ]);
    const allowedWeekdays = [...new Set(input.allowedWeekdays)];

    if (
      allowedWeekdays.length === 0 ||
      allowedWeekdays.some((weekday) => !validWeekdays.has(weekday))
    ) {
      throw new BadRequestException('Выберите хотя бы один допустимый день');
    }

    return {
      allowedCidrs,
      timezone,
      startHour: input.startHour,
      endHour: input.endHour,
      allowedWeekdays,
    };
  }
}
