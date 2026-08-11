import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';

import { AccessSessionService } from '../access/access-session.service';
import { AuditService } from '../audit/audit.service';
import { VaultService } from '../integrations/vault.service';
import { LdapService } from '../ldap/ldap.service';
import { UserAdministrationService } from './user-administration.service';

describe('UserAdministrationService', () => {
  const settings: Record<string, string> = {
    LDAP_USERS_DN: 'ou=People,dc=corp,dc=test',
    LDAP_GROUPS_DN: 'ou=Groups,dc=corp,dc=test',
    LDAP_PRIVILEGED_RESOURCE_GROUP: 'privileged-resource-users',
    LDAP_MANAGEMENT_GROUP: 'admins',
    LDAP_EMPLOYEE_GROUP: 'employees',
    LDAP_GRAFANA_GROUP: 'grafana-users',
    LDAP_MANAGEMENT_VAULT_MOUNT: 'secret',
    LDAP_MANAGEMENT_VAULT_PATH: 'ldap-management',
  };
  const client = {
    bind: jest.fn(),
    unbind: jest.fn(),
    search: jest.fn(),
    add: jest.fn(),
    modify: jest.fn(),
    del: jest.fn(),
  };
  const ldapService = {
    createClient: jest.fn(() => client),
  };
  const vaultService = {
    readSecret: jest.fn(),
  };
  const auditService = {
    record: jest.fn(),
  };
  const accessSessionService = {
    closeUserSessions: jest.fn(),
  };
  let service: UserAdministrationService;

  const employeeGroup = {
    dn: 'cn=employees,ou=Groups,dc=corp,dc=test',
    cn: 'employees',
    objectClass: ['top', 'groupOfNames'],
    member: ['uid=ivanov,ou=People,dc=corp,dc=test'],
  };
  const grafanaGroup = {
    dn: 'cn=grafana-users,ou=Groups,dc=corp,dc=test',
    cn: 'grafana-users',
    objectClass: ['top', 'groupOfNames'],
    member: ['uid=ivanov,ou=People,dc=corp,dc=test'],
  };

  beforeEach(async () => {
    jest.clearAllMocks();
    client.bind.mockResolvedValue(undefined);
    client.unbind.mockResolvedValue(undefined);
    client.add.mockResolvedValue(undefined);
    client.modify.mockResolvedValue(undefined);
    client.del.mockResolvedValue(undefined);
    vaultService.readSecret.mockResolvedValue({
      bindDn: 'cn=admin,dc=corp,dc=test',
      password: 'not-logged',
    });
    auditService.record.mockResolvedValue(undefined);
    accessSessionService.closeUserSessions.mockResolvedValue(2);

    const module = await Test.createTestingModule({
      providers: [
        UserAdministrationService,
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((name: string, fallback?: string) =>
              settings[name] === undefined ? fallback : settings[name],
            ),
            getOrThrow: jest.fn((name: string) => settings[name]),
          },
        },
        { provide: LdapService, useValue: ldapService },
        { provide: VaultService, useValue: vaultService },
        { provide: AuditService, useValue: auditService },
        { provide: AccessSessionService, useValue: accessSessionService },
      ],
    }).compile();

    service = module.get(UserAdministrationService);
  });

  it('creates a passwordless LDAP identity and selected memberships', async () => {
    client.search.mockImplementation(
      (_dn: string, options: { filter: unknown }) => {
        const filter = String(options.filter);

        if (filter.includes('(uid=sidorov)')) {
          return Promise.resolve({ searchEntries: [] });
        }

        if (filter.includes('(cn=employees)')) {
          return Promise.resolve({ searchEntries: [employeeGroup] });
        }

        if (filter.includes('(cn=grafana-users)')) {
          return Promise.resolve({ searchEntries: [grafanaGroup] });
        }

        return Promise.resolve({ searchEntries: [] });
      },
    );

    await expect(
      service.create(
        {
          username: 'sidorov',
          displayName: 'Semen Sidorov',
          surname: 'Sidorov',
          employee: true,
          grafanaUser: true,
          administrator: false,
        },
        {
          actor: {
            username: 'ivanov',
            displayName: 'Ivan Ivanov',
            role: 'admin',
            groups: ['privileged-resource-users'],
            canManageSystem: false,
          },
          ipAddress: '127.0.0.1',
        },
      ),
    ).resolves.toMatchObject({
      username: 'sidorov',
      groups: ['employees', 'grafana-users'],
      role: 'user',
    });

    expect(client.add).toHaveBeenCalledWith(
      'uid=sidorov,ou=People,dc=corp,dc=test',
      {
        objectClass: ['top', 'person', 'organizationalPerson', 'inetOrgPerson'],
        uid: 'sidorov',
        cn: 'Semen Sidorov',
        sn: 'Sidorov',
        displayName: 'Semen Sidorov',
      },
    );
    expect(client.modify).toHaveBeenCalledTimes(2);
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'LDAP_USER_CREATED',
        objectTypeCode: 'LDAP_USER',
        objectName: 'sidorov',
      }),
    );
  });

  it('closes sessions, removes memberships and deletes the LDAP entry', async () => {
    client.search.mockImplementation(
      (_dn: string, options: { filter: unknown }) => {
        const filter = String(options.filter);

        if (filter.includes('(uid=petrov)')) {
          return Promise.resolve({
            searchEntries: [
              {
                dn: 'uid=petrov,ou=People,dc=corp,dc=test',
                uid: 'petrov',
                cn: 'Petr Petrov',
                displayName: 'Petr Petrov',
                sn: 'Petrov',
              },
            ],
          });
        }

        if (filter.includes('(member=uid=petrov')) {
          return Promise.resolve({ searchEntries: [employeeGroup] });
        }

        return Promise.resolve({ searchEntries: [] });
      },
    );

    await expect(
      service.remove('petrov', {
        actor: {
          username: 'ivanov',
          displayName: 'Ivan Ivanov',
          role: 'admin',
          groups: ['privileged-resource-users'],
          canManageSystem: false,
        },
        ipAddress: '127.0.0.1',
      }),
    ).resolves.toBeUndefined();

    expect(accessSessionService.closeUserSessions).toHaveBeenCalledWith(
      'petrov',
    );
    expect(client.modify).toHaveBeenCalledTimes(1);
    expect(client.del).toHaveBeenCalledWith(
      'uid=petrov,ou=People,dc=corp,dc=test',
    );
    expect(client.del.mock.invocationCallOrder[0]).toBeGreaterThan(
      accessSessionService.closeUserSessions.mock.invocationCallOrder[0],
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'LDAP_USER_DELETED',
        objectName: 'petrov',
      }),
    );
  });
});
