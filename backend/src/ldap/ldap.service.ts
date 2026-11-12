import { existsSync, readFileSync } from 'node:fs';
import { ConnectionOptions } from 'node:tls';

import {
  Injectable,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Client, Entry, escapeFilter } from 'ldapts';

export interface LdapUserIdentity {
  username: string;
  displayName: string;
  groups: string[];
  role: 'admin' | 'user';
  canManageSystem: boolean;
  canApproveAccess: boolean;
}

@Injectable()
export class LdapService {
  constructor(private readonly configService: ConfigService) {
    const ldapUrl = this.configService.getOrThrow<string>('LDAP_URL');

    if (
      this.configService.get<string>('NODE_ENV') === 'production' &&
      !ldapUrl.toLowerCase().startsWith('ldaps://')
    ) {
      throw new Error('LDAP_URL must use ldaps:// in production');
    }
  }

  createClient(): Client {
    const ldapUrl = this.configService.getOrThrow<string>('LDAP_URL');

    return new Client({
      url: ldapUrl,
      connectTimeout: 5000,
      timeout: 5000,
      tlsOptions: this.createTlsOptions(ldapUrl),
    });
  }

  isConfigured(): boolean {
    return Boolean(
      this.configService.get<string>('LDAP_URL') &&
      this.configService.get<string>('LDAP_USERS_DN') &&
      this.configService.get<string>('LDAP_GROUPS_DN'),
    );
  }

  async checkHealth(): Promise<void> {
    const client = this.createClient();
    try {
      await this.bindServiceAccount(client);
      const usersDn = this.configService.getOrThrow<string>('LDAP_USERS_DN');
      await client.search(usersDn, {
        scope: 'base',
        filter: '(objectClass=*)',
        attributes: ['dn'],
        sizeLimit: 1,
      });
    } finally {
      await client.unbind().catch(() => undefined);
    }
  }

  async withReadClient<T>(
    operation: (client: Client) => Promise<T>,
  ): Promise<T> {
    const client = this.createClient();

    try {
      await this.bindServiceAccount(client);
      return await operation(client);
    } finally {
      await client.unbind().catch(() => undefined);
    }
  }

  async findIdentity(certificateIdentity: string): Promise<LdapUserIdentity> {
    const identity = certificateIdentity.trim();

    if (!identity) {
      throw new UnauthorizedException('Не удалось определить пользователя');
    }

    const client = this.createClient();

    try {
      await this.bindServiceAccount(client);

      const user = await this.findUser(client, identity);
      const username = this.readRequiredString(user, 'uid');
      const groups = await this.findGroups(client, user.dn, username);
      const privilegedResourceGroup = this.configService.get<string>(
        'LDAP_PRIVILEGED_RESOURCE_GROUP',
        'privileged-resource-users',
      );
      const managementGroup = this.configService.get<string>(
        'LDAP_MANAGEMENT_GROUP',
        'admins',
      );
      const approvalGroup = this.configService.get<string>(
        'LDAP_APPROVER_GROUP',
        'access-approvers',
      );

      return {
        username,
        displayName:
          this.readOptionalString(user, 'displayName') ??
          this.readOptionalString(user, 'cn') ??
          identity,
        groups,
        role: groups.includes(privilegedResourceGroup) ? 'admin' : 'user',
        canManageSystem: groups.includes(managementGroup),
        canApproveAccess: groups.includes(approvalGroup),
      };
    } catch (error: unknown) {
      if (error instanceof UnauthorizedException) {
        throw error;
      }

      throw new ServiceUnavailableException(
        'Не удалось получить сведения о пользователе',
      );
    } finally {
      await client.unbind().catch(() => undefined);
    }
  }

  async findExistingUsernames(usernames: string[]): Promise<Set<string>> {
    const normalizedUsernames = [
      ...new Set(
        usernames
          .map((username) => username.trim().toLowerCase())
          .filter(Boolean),
      ),
    ];
    const existingUsernames = new Set<string>();
    const client = this.createClient();

    try {
      await this.bindServiceAccount(client);

      for (const username of normalizedUsernames) {
        try {
          const user = await this.findUser(client, username);
          existingUsernames.add(
            this.readRequiredString(user, 'uid').trim().toLowerCase(),
          );
        } catch (error: unknown) {
          if (!(error instanceof UnauthorizedException)) throw error;
        }
      }

      return existingUsernames;
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось проверить существование пользователей',
      );
    } finally {
      await client.unbind().catch(() => undefined);
    }
  }

  private async bindServiceAccount(client: Client): Promise<void> {
    const bindDn = this.configService.get<string>('LDAP_BIND_DN');
    const bindPassword = this.configService.get<string>('LDAP_BIND_PASSWORD');

    if (Boolean(bindDn) !== Boolean(bindPassword)) {
      throw new Error(
        'LDAP_BIND_DN and LDAP_BIND_PASSWORD must be configured together',
      );
    }

    if (bindDn && bindPassword) {
      const ldapUrl = this.configService.getOrThrow<string>('LDAP_URL');

      if (!ldapUrl.toLowerCase().startsWith('ldaps://')) {
        throw new Error('LDAP service account requires an ldaps:// connection');
      }

      await client.bind(bindDn, bindPassword);
    }
  }

  private createTlsOptions(ldapUrl: string): ConnectionOptions | undefined {
    if (!ldapUrl.toLowerCase().startsWith('ldaps://')) {
      return undefined;
    }

    const caPath = this.configService.getOrThrow<string>('LDAP_CA_PATH');

    if (!existsSync(caPath)) {
      throw new Error(`LDAP CA certificate not found: ${caPath}`);
    }

    return {
      ca: readFileSync(caPath),
      rejectUnauthorized: true,
      servername: this.configService.get<string>(
        'LDAP_TLS_SERVER_NAME',
        'ldap.corp.test',
      ),
    };
  }

  private async findUser(client: Client, identity: string): Promise<Entry> {
    const usersDn = this.configService.getOrThrow<string>('LDAP_USERS_DN');
    const filter = escapeFilter`(&(|(objectClass=inetOrgPerson)(objectClass=posixAccount)(objectClass=person))(uid=${identity}))`;
    const { searchEntries } = await client.search(usersDn, {
      scope: 'sub',
      filter,
      attributes: ['uid', 'cn', 'displayName'],
      sizeLimit: 2,
    });

    if (searchEntries.length !== 1) {
      throw new UnauthorizedException('Не удалось определить пользователя');
    }

    return searchEntries[0];
  }

  private async findGroups(
    client: Client,
    userDn: string,
    username: string,
  ): Promise<string[]> {
    const groupsDn = this.configService.getOrThrow<string>('LDAP_GROUPS_DN');
    const filter = escapeFilter`(&(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))(|(member=${userDn})(uniqueMember=${userDn})(memberUid=${username})))`;
    const { searchEntries } = await client.search(groupsDn, {
      scope: 'sub',
      filter,
      attributes: ['cn'],
    });

    return searchEntries
      .map((entry) => this.readOptionalString(entry, 'cn'))
      .filter((group): group is string => Boolean(group))
      .sort();
  }

  private readRequiredString(entry: Entry, attribute: string): string {
    const value = this.readOptionalString(entry, attribute);

    if (!value) {
      throw new UnauthorizedException('Не удалось определить пользователя');
    }

    return value;
  }

  private readOptionalString(
    entry: Entry,
    attribute: string,
  ): string | undefined {
    const value = entry[attribute];

    if (typeof value === 'string') {
      return value;
    }

    if (Array.isArray(value) && typeof value[0] === 'string') {
      return value[0];
    }

    return undefined;
  }
}
