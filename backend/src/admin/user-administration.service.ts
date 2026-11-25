import { randomUUID } from 'node:crypto';

import { Attribute, Change, Client, Entry, escapeFilter } from 'ldapts';
import {
  BadRequestException,
  ConflictException,
  HttpException,
  Injectable,
  Logger,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

import { AccessSessionService } from '../access/access-session.service';
import {
  AuditActionCode,
  AuditEventTypeCode,
  AuditService,
} from '../audit/audit.service';
import { DemoCertificateRegistryService } from '../auth/demo-certificate-registry.service';
import { HardwareTokenValidationService } from '../auth/hardware-token-validation.service';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import {
  defaultUserAccessPolicy,
  ResourceService,
  ResourceSummary,
  UserResourceAssignmentValues,
  UserAccessPolicyValues,
} from '../resources/resource.service';
import { CreateLdapUserDto } from './dto/create-ldap-user.dto';
import { LdapManagementCredentialService } from './ldap-management-credential.service';
import { UpdateLdapUserAccessDto } from './dto/update-ldap-user-access.dto';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress: string;
}

interface ManagedGroup {
  dn: string;
  name: string;
  membershipAttribute: 'member' | 'uniqueMember' | 'memberUid';
  membershipValues: string[];
}

interface ManagedUserEntry {
  dn: string;
  username: string;
  displayName: string;
  surname: string;
}

export interface LdapUserAdministrationSummary {
  username: string;
  displayName: string;
  surname: string;
  groups: string[];
  role: 'admin' | 'user';
  canManageSystem: boolean;
  canApproveAccess: boolean;
  postgresAccess: 'none' | 'read_only' | 'read_write';
  resourceAccesses: ResourceAccessAssignment[];
}

export interface ResourceAccessAssignment {
  resourceCode: string;
  credentialReferenceId: string;
  accessLevel: 'standard' | 'read_only' | 'read_write';
  accessPolicy: UserAccessPolicyValues;
}

@Injectable()
export class UserAdministrationService {
  private readonly logger = new Logger(UserAdministrationService.name);

  constructor(
    private readonly configService: ConfigService,
    private readonly ldapService: LdapService,
    private readonly ldapManagementCredentialService: LdapManagementCredentialService,
    private readonly auditService: AuditService,
    private readonly accessSessionService: AccessSessionService,
    private readonly resourceService: ResourceService,
    private readonly hardwareTokens: HardwareTokenValidationService,
    private readonly demoCertificates: DemoCertificateRegistryService,
  ) {}

  async list(): Promise<LdapUserAdministrationSummary[]> {
    try {
      return await this.ldapService.withReadClient((client) =>
        this.listWithClient(client),
      );
    } catch (error: unknown) {
      if (error instanceof HttpException) {
        throw error;
      }

      this.logger.error('Could not list LDAP users');
      throw new ServiceUnavailableException(
        'Не удалось получить список пользователей LDAP',
      );
    }
  }

  async create(
    input: CreateLdapUserDto,
    context: AdministrationContext,
  ): Promise<LdapUserAdministrationSummary> {
    const username = input.username.trim().toLowerCase();
    const firstName = input.firstName.trim();
    const middleName = input.middleName?.trim();
    const surname = input.surname.trim();
    const displayName = [firstName, middleName, surname]
      .filter((part): part is string => Boolean(part))
      .join(' ');
    const correlationId = randomUUID();

    this.assertExclusiveSystemRole(
      input.systemAdministrator === true,
      input.resourceAccesses,
    );

    await this.recordAudit(
      correlationId,
      'LDAP_USER_CREATE_REQUESTED',
      'SUCCESS',
      'INFO',
      'create_ldap_user',
      username,
      context,
      'Запрос на создание пользователя принят до изменения LDAP',
    );

    try {
      const created = await this.withManagementClient(async (client) => {
        const existing = await this.findUser(client, username);

        if (existing) {
          throw new ConflictException('Пользователь LDAP уже существует');
        }

        const usersDn = this.configService.getOrThrow<string>('LDAP_USERS_DN');
        const userDn = `uid=${username},${usersDn}`;
        const resources = await this.resourceService.listAll();
        const desiredGroups = this.getDesiredGroups(
          input.resourceAccesses,
          resources,
        );
        if (input.systemAdministrator === true) {
          desiredGroups.add(this.getManagementGroup());
        }
        const addedMemberships: ManagedGroup[] = [];

        await client.add(userDn, {
          objectClass: [
            'top',
            'person',
            'organizationalPerson',
            'inetOrgPerson',
          ],
          uid: username,
          cn: displayName,
          givenName: firstName,
          sn: surname,
          displayName,
        });

        try {
          for (const groupName of desiredGroups) {
            const group = await this.findGroup(client, groupName);
            const membershipValue = this.getMembershipValue(
              group,
              userDn,
              username,
            );

            await this.changeMembership(client, group, membershipValue, 'add');
            addedMemberships.push(group);
          }

          await this.resourceService.replaceUserAccessPolicies(
            username,
            input.resourceAccesses,
            resources,
            context.actor.username,
          );
          const resourceAssignments =
            await this.resourceService.listUserResourceAssignments(username);

          const groups = [...desiredGroups].sort();

          return {
            username,
            displayName,
            surname,
            groups,
            role: groups.includes(this.getManagementGroup()) ? 'admin' : 'user',
            canManageSystem: groups.includes(this.getManagementGroup()),
            canApproveAccess: groups.includes(this.getApprovalGroup()),
            postgresAccess: this.getPostgresAccess(groups),
            resourceAccesses: this.getResourceAccesses(
              groups,
              resources,
              resourceAssignments,
            ),
          } satisfies LdapUserAdministrationSummary;
        } catch (error: unknown) {
          for (const group of addedMemberships.reverse()) {
            const membershipValue = this.getMembershipValue(
              group,
              userDn,
              username,
            );
            await this.changeMembership(
              client,
              group,
              membershipValue,
              'delete',
            ).catch(() => undefined);
          }

          await client.del(userDn).catch(() => undefined);
          throw error;
        }
      });

      await this.recordAuditBestEffort(
        correlationId,
        'LDAP_USER_CREATED',
        'SUCCESS',
        'INFO',
        'create_ldap_user',
        username,
        context,
        `Пользователь создан; группы: ${created.groups.join(', ') || 'нет'}`,
      );
      await this.recordResourceAccessChanges(
        correlationId,
        username,
        created.resourceAccesses.map((assignment) => assignment.resourceCode),
        [],
        context,
      );

      return created;
    } catch (error: unknown) {
      await this.recordAuditBestEffort(
        correlationId,
        'LDAP_USER_CREATE_FAILED',
        'ERROR',
        'ERROR',
        'create_ldap_user',
        username,
        context,
        'Создание пользователя LDAP завершилось ошибкой',
      );
      throw this.toPublicError(error, 'Не удалось создать пользователя LDAP');
    }
  }

  async updateAccess(
    username: string,
    input: UpdateLdapUserAccessDto,
    context: AdministrationContext,
  ): Promise<LdapUserAdministrationSummary> {
    const normalizedUsername = username.trim().toLowerCase();
    const correlationId = randomUUID();
    let previousResourceCodes = new Set<string>();

    try {
      const updated = await this.withManagementClient(async (client) => {
        const user = await this.findUser(client, normalizedUsername);

        if (!user) {
          throw new NotFoundException('Пользователь LDAP не найден');
        }

        const currentGroups = await this.findUserGroups(
          client,
          user.dn,
          user.username,
        );
        const currentGroupNames = new Set(
          currentGroups.map((group) => group.name),
        );
        const managementGroup = this.getManagementGroup();
        const currentlyManagesSystem = currentGroupNames.has(managementGroup);
        const shouldManageSystem =
          input.systemAdministrator ?? currentlyManagesSystem;

        this.assertExclusiveSystemRole(
          shouldManageSystem,
          input.resourceAccesses,
        );

        if (currentlyManagesSystem && !shouldManageSystem) {
          if (normalizedUsername === context.actor.username.toLowerCase()) {
            throw new ConflictException(
              'Нельзя снять роль администратора системы у своей учётной записи',
            );
          }

          const users = await this.listWithClient(client);
          const administratorCount = users.filter(
            (candidate) => candidate.canManageSystem,
          ).length;
          if (administratorCount <= 1) {
            throw new ConflictException(
              'Нельзя снять роль у последнего администратора системы',
            );
          }
        }

        const resources = await this.resourceService.listAll();
        const currentResourceAssignments =
          await this.resourceService.listUserResourceAssignments(
            normalizedUsername,
          );
        previousResourceCodes = new Set(
          this.getResourceAccesses(
            [...currentGroupNames],
            resources,
            currentResourceAssignments,
          ).map((assignment) => assignment.resourceCode),
        );
        const desiredGroups = this.getDesiredGroups(
          input.resourceAccesses,
          resources,
          currentGroupNames,
        );
        if (shouldManageSystem) {
          desiredGroups.add(managementGroup);
        }
        const managedGroups = this.getManagedAccessGroups(resources);
        managedGroups.add(managementGroup);
        const currentManagedGroups = new Map(
          currentGroups
            .filter((group) => managedGroups.has(group.name))
            .map((group) => [group.name, group]),
        );
        const addedGroups: ManagedGroup[] = [];
        const removedGroups: ManagedGroup[] = [];

        try {
          for (const groupName of desiredGroups) {
            if (currentManagedGroups.has(groupName)) {
              continue;
            }

            const group = await this.findGroup(client, groupName);
            await this.changeMembership(
              client,
              group,
              this.getMembershipValue(group, user.dn, user.username),
              'add',
            );
            addedGroups.push(group);
          }

          for (const [groupName, group] of currentManagedGroups) {
            if (desiredGroups.has(groupName)) {
              continue;
            }

            await this.changeMembership(
              client,
              group,
              this.getMembershipValue(group, user.dn, user.username),
              'delete',
            );
            removedGroups.push(group);
          }

          await this.accessSessionService.closeUserSessions(normalizedUsername);

          await this.resourceService.replaceUserAccessPolicies(
            normalizedUsername,
            input.resourceAccesses,
            resources,
            context.actor.username,
          );
          const resourceAssignments =
            await this.resourceService.listUserResourceAssignments(
              normalizedUsername,
            );

          const preservedGroups = currentGroups
            .map((group) => group.name)
            .filter((groupName) => !managedGroups.has(groupName));
          const groups = [
            ...new Set([...preservedGroups, ...desiredGroups]),
          ].sort();

          return {
            username: user.username,
            displayName: user.displayName,
            surname: user.surname,
            groups,
            role: groups.includes(this.getManagementGroup()) ? 'admin' : 'user',
            canManageSystem: groups.includes(this.getManagementGroup()),
            canApproveAccess: groups.includes(this.getApprovalGroup()),
            postgresAccess: this.getPostgresAccess(groups),
            resourceAccesses: this.getResourceAccesses(
              groups,
              resources,
              resourceAssignments,
            ),
          } satisfies LdapUserAdministrationSummary;
        } catch (error: unknown) {
          for (const group of addedGroups.reverse()) {
            await this.changeMembership(
              client,
              group,
              this.getMembershipValue(group, user.dn, user.username),
              'delete',
            ).catch(() => undefined);
          }

          for (const group of removedGroups.reverse()) {
            await this.changeMembership(
              client,
              group,
              this.getMembershipValue(group, user.dn, user.username),
              'add',
            ).catch(() => undefined);
          }

          throw error;
        }
      });

      await this.recordAuditBestEffort(
        correlationId,
        'LDAP_USER_ACCESS_UPDATED',
        'SUCCESS',
        'WARN',
        'update_ldap_user_access',
        normalizedUsername,
        context,
        `Права доступа пользователя изменены; группы: ${updated.groups.join(', ') || 'нет'}`,
      );
      const updatedResourceCodes = new Set(
        updated.resourceAccesses.map((assignment) => assignment.resourceCode),
      );
      await this.recordResourceAccessChanges(
        correlationId,
        normalizedUsername,
        [...updatedResourceCodes].filter(
          (resourceCode) => !previousResourceCodes.has(resourceCode),
        ),
        [...previousResourceCodes].filter(
          (resourceCode) => !updatedResourceCodes.has(resourceCode),
        ),
        context,
      );

      return updated;
    } catch (error: unknown) {
      throw this.toPublicError(
        error,
        'Не удалось изменить права доступа пользователя LDAP',
      );
    }
  }

  async terminateSessions(
    username: string,
    context: AdministrationContext,
  ): Promise<{ closedSessions: number }> {
    const normalizedUsername = username.trim().toLowerCase();
    const correlationId = randomUUID();

    try {
      await this.withManagementClient(async (client) => {
        if (!(await this.findUser(client, normalizedUsername))) {
          throw new NotFoundException('Пользователь LDAP не найден');
        }
      });

      const closedSessions =
        await this.accessSessionService.closeUserSessions(normalizedUsername);

      await this.recordAuditBestEffort(
        correlationId,
        'LDAP_USER_SESSIONS_TERMINATED',
        'SUCCESS',
        'WARN',
        'close_session',
        normalizedUsername,
        context,
        `Администратор завершил активные сессии пользователя; закрыто: ${closedSessions}`,
      );

      return { closedSessions };
    } catch (error: unknown) {
      throw this.toPublicError(
        error,
        'Не удалось завершить активные сессии пользователя',
      );
    }
  }

  async remove(
    username: string,
    context: AdministrationContext,
  ): Promise<void> {
    const normalizedUsername = username.trim().toLowerCase();
    const correlationId = randomUUID();

    await this.recordAudit(
      correlationId,
      'LDAP_USER_DELETE_REQUESTED',
      'SUCCESS',
      'WARN',
      'delete_ldap_user',
      normalizedUsername,
      context,
      'Запрос на удаление пользователя принят до изменения LDAP',
    );

    try {
      const [hasToken, hasCertificate] = await Promise.all([
        this.hardwareTokens.hasBoundTokenForOwner(normalizedUsername),
        this.demoCertificates.hasBoundCertificateForUser(normalizedUsername),
      ]);
      if (hasToken || hasCertificate) {
        throw new ConflictException(
          'Нельзя удалить пользователя, пока к нему привязан действующий или приостановленный токен либо сертификат',
        );
      }

      const closedSessions = await this.withManagementClient(async (client) => {
        const user = await this.findUser(client, normalizedUsername);

        if (!user) {
          throw new NotFoundException('Пользователь LDAP не найден');
        }

        const groups = await this.findUserGroups(
          client,
          user.dn,
          user.username,
        );

        if (groups.some((group) => group.name === this.getManagementGroup())) {
          const users = await this.listWithClient(client);
          const administratorCount = users.filter(
            (candidate) => candidate.canManageSystem,
          ).length;

          if (administratorCount <= 1) {
            throw new ConflictException(
              'Нельзя удалить последнего администратора системы',
            );
          }
        }

        const sessions =
          await this.accessSessionService.closeUserSessions(normalizedUsername);
        const removedMemberships: ManagedGroup[] = [];

        try {
          for (const group of groups) {
            const membershipValue = this.getMembershipValue(
              group,
              user.dn,
              user.username,
            );

            await this.changeMembership(
              client,
              group,
              membershipValue,
              'delete',
            );
            removedMemberships.push(group);
          }

          await client.del(user.dn);
        } catch (error: unknown) {
          for (const group of removedMemberships.reverse()) {
            const membershipValue = this.getMembershipValue(
              group,
              user.dn,
              user.username,
            );
            await this.changeMembership(
              client,
              group,
              membershipValue,
              'add',
            ).catch(() => undefined);
          }
          throw error;
        }

        return sessions;
      });

      await this.resourceService
        .deleteUserAccessPolicies(normalizedUsername)
        .catch(() =>
          this.logger.warn(
            `Could not remove stale access policies for ${normalizedUsername}`,
          ),
        );

      await this.recordAuditBestEffort(
        correlationId,
        'LDAP_USER_DELETED',
        'SUCCESS',
        'WARN',
        'delete_ldap_user',
        normalizedUsername,
        context,
        `Пользователь удалён; закрыто активных сессий: ${closedSessions}`,
      );
    } catch (error: unknown) {
      await this.recordAuditBestEffort(
        correlationId,
        'LDAP_USER_DELETE_FAILED',
        'ERROR',
        'ERROR',
        'delete_ldap_user',
        normalizedUsername,
        context,
        'Удаление пользователя LDAP завершилось ошибкой',
      );
      throw this.toPublicError(error, 'Не удалось удалить пользователя LDAP');
    }
  }

  private async listWithClient(
    client: Client,
  ): Promise<LdapUserAdministrationSummary[]> {
    const resources = await this.resourceService.listAll();
    const usersDn = this.configService.getOrThrow<string>('LDAP_USERS_DN');
    const { searchEntries } = await client.search(usersDn, {
      scope: 'sub',
      filter:
        '(&(|(objectClass=inetOrgPerson)(objectClass=posixAccount)(objectClass=person))(uid=*))',
      attributes: ['uid', 'cn', 'displayName', 'sn'],
      sizeLimit: 1000,
    });
    const users = searchEntries
      .map((entry) => this.toManagedUser(entry))
      .filter((entry): entry is ManagedUserEntry => entry !== undefined);
    const groups = await this.listGroups(client);
    const managementGroup = this.getManagementGroup();
    const approvalGroup = this.getApprovalGroup();

    const summaries = await Promise.all(
      users.map(async (user) => {
        const memberships = groups
          .filter((group) =>
            group.membershipValues.some((value) =>
              this.membershipMatches(
                group.membershipAttribute,
                value,
                user.dn,
                user.username,
              ),
            ),
          )
          .map((group) => group.name)
          .sort();

        const resourceAssignments =
          await this.resourceService.listUserResourceAssignments(user.username);

        return {
          username: user.username,
          displayName: user.displayName,
          surname: user.surname,
          groups: memberships,
          role: memberships.includes(managementGroup) ? 'admin' : 'user',
          canManageSystem: memberships.includes(managementGroup),
          canApproveAccess: memberships.includes(approvalGroup),
          postgresAccess: this.getPostgresAccess(memberships),
          resourceAccesses: this.getResourceAccesses(
            memberships,
            resources,
            resourceAssignments,
          ),
        } satisfies LdapUserAdministrationSummary;
      }),
    );

    return summaries.sort((left, right) =>
      left.username.localeCompare(right.username),
    );
  }

  private async findUser(
    client: Client,
    username: string,
  ): Promise<ManagedUserEntry | undefined> {
    const usersDn = this.configService.getOrThrow<string>('LDAP_USERS_DN');
    const filter = escapeFilter`(&(|(objectClass=inetOrgPerson)(objectClass=posixAccount)(objectClass=person))(uid=${username}))`;
    const { searchEntries } = await client.search(usersDn, {
      scope: 'sub',
      filter,
      attributes: ['uid', 'cn', 'displayName', 'sn'],
      sizeLimit: 2,
    });

    if (searchEntries.length > 1) {
      throw new ConflictException(
        'В LDAP найдено несколько записей пользователя',
      );
    }

    return searchEntries[0] ? this.toManagedUser(searchEntries[0]) : undefined;
  }

  private async listGroups(client: Client): Promise<ManagedGroup[]> {
    const groupsDn = this.configService.getOrThrow<string>('LDAP_GROUPS_DN');
    const { searchEntries } = await client.search(groupsDn, {
      scope: 'sub',
      filter:
        '(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))',
      attributes: ['cn', 'objectClass', 'member', 'uniqueMember', 'memberUid'],
      sizeLimit: 1000,
    });

    return searchEntries
      .map((entry) => this.toManagedGroup(entry))
      .filter((entry): entry is ManagedGroup => entry !== undefined);
  }

  private async findGroup(
    client: Client,
    groupName: string,
  ): Promise<ManagedGroup> {
    const groupsDn = this.configService.getOrThrow<string>('LDAP_GROUPS_DN');
    const filter = escapeFilter`(&(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))(cn=${groupName}))`;
    const { searchEntries } = await client.search(groupsDn, {
      scope: 'sub',
      filter,
      attributes: ['cn', 'objectClass', 'member', 'uniqueMember', 'memberUid'],
      sizeLimit: 2,
    });

    if (searchEntries.length === 0) {
      const gidNumber = this.getAutomaticallyManagedGid(groupName);

      if (gidNumber !== undefined) {
        const groupDn = `cn=${groupName},${groupsDn}`;
        await client.add(groupDn, {
          objectClass: ['top', 'posixGroup'],
          cn: groupName,
          gidNumber: String(gidNumber),
        });

        return {
          dn: groupDn,
          name: groupName,
          membershipAttribute: 'memberUid',
          membershipValues: [],
        };
      }
    }

    if (searchEntries.length !== 1) {
      throw new ServiceUnavailableException(
        `Управляемая группа LDAP не найдена: ${groupName}`,
      );
    }

    const group = this.toManagedGroup(searchEntries[0]);

    if (!group) {
      throw new ServiceUnavailableException(
        `Группа LDAP имеет неподдерживаемый тип: ${groupName}`,
      );
    }

    return group;
  }

  private async findUserGroups(
    client: Client,
    userDn: string,
    username: string,
  ): Promise<ManagedGroup[]> {
    const groupsDn = this.configService.getOrThrow<string>('LDAP_GROUPS_DN');
    const filter = escapeFilter`(&(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))(|(member=${userDn})(uniqueMember=${userDn})(memberUid=${username})))`;
    const { searchEntries } = await client.search(groupsDn, {
      scope: 'sub',
      filter,
      attributes: ['cn', 'objectClass', 'member', 'uniqueMember', 'memberUid'],
    });

    return searchEntries
      .map((entry) => this.toManagedGroup(entry))
      .filter((entry): entry is ManagedGroup => entry !== undefined);
  }

  private toManagedUser(entry: Entry): ManagedUserEntry | undefined {
    const username = this.readFirst(entry, 'uid');

    if (!username) {
      return undefined;
    }

    return {
      dn: entry.dn,
      username,
      displayName:
        this.readFirst(entry, 'displayName') ??
        this.readFirst(entry, 'cn') ??
        username,
      surname: this.readFirst(entry, 'sn') ?? '—',
    };
  }

  private toManagedGroup(entry: Entry): ManagedGroup | undefined {
    const name = this.readFirst(entry, 'cn');
    const objectClasses = this.readStrings(entry, 'objectClass').map((value) =>
      value.toLowerCase(),
    );

    if (!name) {
      return undefined;
    }

    if (objectClasses.includes('groupofnames')) {
      return {
        dn: entry.dn,
        name,
        membershipAttribute: 'member',
        membershipValues: this.readStrings(entry, 'member'),
      };
    }

    if (objectClasses.includes('groupofuniquenames')) {
      return {
        dn: entry.dn,
        name,
        membershipAttribute: 'uniqueMember',
        membershipValues: this.readStrings(entry, 'uniqueMember'),
      };
    }

    if (objectClasses.includes('posixgroup')) {
      return {
        dn: entry.dn,
        name,
        membershipAttribute: 'memberUid',
        membershipValues: this.readStrings(entry, 'memberUid'),
      };
    }

    return undefined;
  }

  private async changeMembership(
    client: Client,
    group: ManagedGroup,
    value: string,
    operation: 'add' | 'delete',
  ): Promise<void> {
    const emptyGroupPlaceholder = this.getEmptyGroupPlaceholder();
    const actualMembers = group.membershipValues.filter(
      (member) => member.toLowerCase() !== emptyGroupPlaceholder.toLowerCase(),
    );
    const removesLastRequiredMember =
      operation === 'delete' &&
      group.membershipAttribute !== 'memberUid' &&
      actualMembers.length === 1 &&
      actualMembers[0]?.toLowerCase() === value.toLowerCase();

    await client.modify(
      group.dn,
      new Change({
        operation: removesLastRequiredMember ? 'replace' : operation,
        modification: new Attribute({
          type: group.membershipAttribute,
          values: [removesLastRequiredMember ? emptyGroupPlaceholder : value],
        }),
      }),
    );
  }

  private getEmptyGroupPlaceholder(): string {
    return this.configService.getOrThrow<string>('LDAP_BASE_DN');
  }

  private getMembershipValue(
    group: ManagedGroup,
    userDn: string,
    username: string,
  ): string {
    return group.membershipAttribute === 'memberUid' ? username : userDn;
  }

  private membershipMatches(
    attribute: ManagedGroup['membershipAttribute'],
    value: string,
    userDn: string,
    username: string,
  ): boolean {
    return attribute === 'memberUid'
      ? value.toLowerCase() === username.toLowerCase()
      : value.toLowerCase() === userDn.toLowerCase();
  }

  private getDesiredGroups(
    assignments: Array<
      Pick<ResourceAccessAssignment, 'resourceCode' | 'accessLevel'>
    >,
    resources: ResourceSummary[],
    currentGroups: Set<string> = new Set(),
  ): Set<string> {
    const groups = new Set<string>();
    const resourcesByCode = new Map(
      resources.map((resource) => [resource.code, resource]),
    );

    for (const assignment of assignments) {
      const resource = resourcesByCode.get(assignment.resourceCode);

      if (!resource) {
        throw new NotFoundException(
          `Ресурс не найден: ${assignment.resourceCode}`,
        );
      }

      if (assignment.accessLevel !== 'standard') {
        throw new ConflictException(
          `Уровень доступа к ресурсу ${resource.name} определяется целевой системой`,
        );
      }
      const desiredGroup = this.getResourceGroup(resource.code);

      if (!resource.active && !currentGroups.has(desiredGroup)) {
        throw new ConflictException(
          `Нельзя назначить отключённый ресурс: ${resource.name}`,
        );
      }

      groups.add(desiredGroup);
    }

    return groups;
  }

  private assertExclusiveSystemRole(
    systemAdministrator: boolean,
    resourceAccesses: ReadonlyArray<unknown>,
  ): void {
    if (systemAdministrator && resourceAccesses.length > 0) {
      throw new BadRequestException(
        'Системный администратор не может иметь доступ к защищённым ресурсам',
      );
    }
  }

  private getManagedAccessGroups(resources: ResourceSummary[]): Set<string> {
    return new Set([
      ...resources.map((resource) => this.getResourceGroup(resource.code)),
      this.getPostgresReaderGroup(),
      this.getPostgresEditorGroup(),
    ]);
  }

  private getResourceAccesses(
    groups: string[],
    resources: ResourceSummary[],
    resourceAssignments: Map<string, UserResourceAssignmentValues>,
  ): ResourceAccessAssignment[] {
    const assignments: ResourceAccessAssignment[] = [];

    for (const resource of resources) {
      const hasLegacyPostgresAccess =
        resource.code === 'postgres-demo' &&
        this.getPostgresAccess(groups) !== 'none';
      if (
        groups.includes(this.getResourceGroup(resource.code)) ||
        hasLegacyPostgresAccess
      ) {
        const storedAssignment = resourceAssignments.get(resource.code);
        if (
          resource.code === 'postgres-demo' &&
          !storedAssignment?.credentialReferenceId
        ) {
          continue;
        }
        assignments.push({
          resourceCode: resource.code,
          credentialReferenceId:
            storedAssignment?.credentialReferenceId ??
            resource.credentialReferenceId,
          accessLevel: 'standard',
          accessPolicy:
            storedAssignment?.accessPolicy ?? defaultUserAccessPolicy(),
        });
      }
    }

    return assignments;
  }

  private getResourceGroup(resourceCode: string): string {
    if (resourceCode === 'test-app') {
      return this.configService.get<string>('LDAP_EMPLOYEE_GROUP', 'employees');
    }

    if (resourceCode === 'grafana') {
      return this.configService.get<string>(
        'LDAP_GRAFANA_GROUP',
        'grafana-users',
      );
    }

    if (resourceCode === 'admin-panel') {
      return this.getPrivilegedResourceGroup();
    }

    return `resource-${resourceCode}-users`;
  }

  private getPostgresReaderGroup(): string {
    return 'postgres-demo-readers';
  }

  private getPostgresEditorGroup(): string {
    return 'postgres-demo-editors';
  }

  private getPostgresAccess(
    groups: string[],
  ): 'none' | 'read_only' | 'read_write' {
    if (groups.includes(this.getPostgresEditorGroup())) {
      return 'read_write';
    }

    if (groups.includes(this.getPostgresReaderGroup())) {
      return 'read_only';
    }

    return 'none';
  }

  private getAutomaticallyManagedGid(groupName: string): number | undefined {
    if (groupName === this.getPostgresReaderGroup()) {
      return 24001;
    }

    if (groupName === this.getPostgresEditorGroup()) {
      return 24002;
    }

    if (groupName.startsWith('resource-') && groupName.endsWith('-users')) {
      let hash = 2166136261;

      for (const character of groupName) {
        hash ^= character.charCodeAt(0);
        hash = Math.imul(hash, 16777619);
      }

      return 30000 + ((hash >>> 0) % 30000);
    }

    return undefined;
  }

  private getPrivilegedResourceGroup(): string {
    return this.configService.get<string>(
      'LDAP_PRIVILEGED_RESOURCE_GROUP',
      'privileged-resource-users',
    );
  }

  private getManagementGroup(): string {
    return this.configService.get<string>('LDAP_MANAGEMENT_GROUP', 'admins');
  }

  private getApprovalGroup(): string {
    return this.configService.get<string>(
      'LDAP_APPROVER_GROUP',
      'access-approvers',
    );
  }

  private async withManagementClient<T>(
    operation: (client: Client) => Promise<T>,
  ): Promise<T> {
    return this.ldapManagementCredentialService.withClient(operation);
  }

  private readFirst(entry: Entry, attribute: string): string | undefined {
    return this.readStrings(entry, attribute)[0];
  }

  private readStrings(entry: Entry, attribute: string): string[] {
    const value = entry[attribute];

    if (typeof value === 'string') {
      return [value];
    }

    if (Array.isArray(value)) {
      return value.filter((item): item is string => typeof item === 'string');
    }

    return [];
  }

  private async recordAudit(
    correlationId: string,
    eventTypeCode: AuditEventTypeCode,
    resultCode: 'SUCCESS' | 'ERROR',
    severityCode: 'INFO' | 'WARN' | 'ERROR',
    actionCode: AuditActionCode,
    objectName: string,
    context: AdministrationContext,
    message: string,
  ): Promise<void> {
    await this.auditService.record({
      correlationId,
      eventTypeCode,
      resultCode,
      severityCode,
      actionCode,
      objectTypeCode: 'LDAP_USER',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName,
      ipAddress: context.ipAddress,
      message,
    });
  }

  private async recordAuditBestEffort(
    ...input: Parameters<UserAdministrationService['recordAudit']>
  ): Promise<void> {
    try {
      await this.recordAudit(...input);
    } catch {
      this.logger.error(
        `Could not record LDAP user administration completion for ${input[5]}`,
      );
    }
  }

  private async recordResourceAccessChanges(
    correlationId: string,
    username: string,
    grantedResourceCodes: string[],
    revokedResourceCodes: string[],
    context: AdministrationContext,
  ): Promise<void> {
    for (const resourceCode of grantedResourceCodes) {
      await this.recordAuditBestEffort(
        correlationId,
        'LDAP_USER_RESOURCE_ACCESS_GRANTED',
        'SUCCESS',
        'INFO',
        'update_ldap_user_access',
        `${username}:${resourceCode}`,
        context,
        `Пользователю ${username} назначен доступ к ресурсу ${resourceCode}`,
      );
    }

    for (const resourceCode of revokedResourceCodes) {
      await this.recordAuditBestEffort(
        correlationId,
        'LDAP_USER_RESOURCE_ACCESS_REVOKED',
        'SUCCESS',
        'WARN',
        'update_ldap_user_access',
        `${username}:${resourceCode}`,
        context,
        `У пользователя ${username} отозван доступ к ресурсу ${resourceCode}`,
      );
    }
  }

  private toPublicError(error: unknown, fallback: string): HttpException {
    if (error instanceof HttpException) {
      return error;
    }

    this.logger.error(`${fallback}: ${this.describeOperationalError(error)}`);
    return new ServiceUnavailableException(fallback);
  }

  private describeOperationalError(error: unknown): string {
    if (!(error instanceof Error)) {
      return 'unknown operational error';
    }

    const candidate = error as Error & {
      code?: unknown;
      errno?: unknown;
      sqlState?: unknown;
    };
    const code = [candidate.code, candidate.errno, candidate.sqlState].find(
      (value) => typeof value === 'string' || typeof value === 'number',
    );
    const safeMessage = error.message
      .replace(/password\s*[=:]\s*\S+/gi, 'password=[REDACTED]')
      .replace(/secret\s*[=:]\s*\S+/gi, 'secret=[REDACTED]')
      .slice(0, 500);

    return `${error.name}${code === undefined ? '' : ` (${String(code)})`}: ${safeMessage}`;
  }
}
