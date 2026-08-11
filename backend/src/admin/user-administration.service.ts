import { randomUUID } from 'node:crypto';

import { Attribute, Change, Client, Entry, escapeFilter } from 'ldapts';
import {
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
import { VaultService } from '../integrations/vault.service';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { CreateLdapUserDto } from './dto/create-ldap-user.dto';

interface LdapManagementSecret {
  bindDn: string;
  password: string;
}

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
}

@Injectable()
export class UserAdministrationService {
  private readonly logger = new Logger(UserAdministrationService.name);

  constructor(
    private readonly configService: ConfigService,
    private readonly ldapService: LdapService,
    private readonly vaultService: VaultService,
    private readonly auditService: AuditService,
    private readonly accessSessionService: AccessSessionService,
  ) {}

  async list(): Promise<LdapUserAdministrationSummary[]> {
    try {
      return await this.withManagementClient((client) =>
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
    const correlationId = randomUUID();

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
        const desiredGroups = this.getDesiredGroups(input);
        const addedMemberships: ManagedGroup[] = [];

        await client.add(userDn, {
          objectClass: [
            'top',
            'person',
            'organizationalPerson',
            'inetOrgPerson',
          ],
          uid: username,
          cn: input.displayName.trim(),
          sn: input.surname.trim(),
          displayName: input.displayName.trim(),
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

        const groups = [...desiredGroups].sort();

        return {
          username,
          displayName: input.displayName.trim(),
          surname: input.surname.trim(),
          groups,
          role: groups.includes(this.getPrivilegedResourceGroup())
            ? 'admin'
            : 'user',
          canManageSystem: false,
        } satisfies LdapUserAdministrationSummary;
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
    const privilegedResourceGroup = this.getPrivilegedResourceGroup();
    const managementGroup = this.getManagementGroup();

    return users
      .map((user) => {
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

        return {
          username: user.username,
          displayName: user.displayName,
          surname: user.surname,
          groups: memberships,
          role: memberships.includes(privilegedResourceGroup)
            ? 'admin'
            : 'user',
          canManageSystem: memberships.includes(managementGroup),
        } satisfies LdapUserAdministrationSummary;
      })
      .sort((left, right) => left.username.localeCompare(right.username));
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
    await client.modify(
      group.dn,
      new Change({
        operation,
        modification: new Attribute({
          type: group.membershipAttribute,
          values: [value],
        }),
      }),
    );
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

  private getDesiredGroups(input: CreateLdapUserDto): Set<string> {
    const groups = new Set<string>();

    if (input.employee !== false) {
      groups.add(
        this.configService.get<string>('LDAP_EMPLOYEE_GROUP', 'employees'),
      );
    }

    if (input.grafanaUser === true) {
      groups.add(
        this.configService.get<string>('LDAP_GRAFANA_GROUP', 'grafana-users'),
      );
    }

    if (input.administrator === true) {
      groups.add(this.getPrivilegedResourceGroup());
    }

    return groups;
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

  private async withManagementClient<T>(
    operation: (client: Client) => Promise<T>,
  ): Promise<T> {
    const mount = this.configService.get<string>(
      'LDAP_MANAGEMENT_VAULT_MOUNT',
      'secret',
    );
    const path = this.configService.get<string>(
      'LDAP_MANAGEMENT_VAULT_PATH',
      'ldap-management',
    );
    const secret = await this.vaultService.readSecret<LdapManagementSecret>(
      path,
      mount,
    );

    if (
      typeof secret.bindDn !== 'string' ||
      secret.bindDn.trim().length === 0 ||
      typeof secret.password !== 'string' ||
      secret.password.length === 0
    ) {
      secret.password = '';
      throw new ServiceUnavailableException(
        'Секрет управления LDAP имеет неверный формат',
      );
    }

    const client = this.ldapService.createClient();

    try {
      await client.bind(secret.bindDn, secret.password);
      return await operation(client);
    } finally {
      secret.bindDn = '';
      secret.password = '';
      await client.unbind().catch(() => undefined);
    }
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

  private toPublicError(error: unknown, fallback: string): HttpException {
    if (error instanceof HttpException) {
      return error;
    }

    this.logger.error(fallback);
    return new ServiceUnavailableException(fallback);
  }
}
