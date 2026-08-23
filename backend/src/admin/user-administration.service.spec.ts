import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';

import { AccessSessionService } from '../access/access-session.service';
import { AuditService } from '../audit/audit.service';
import { ResourceService } from '../resources/resource.service';
import { LdapManagementCredentialService } from './ldap-management-credential.service';
import { UserAdministrationService } from './user-administration.service';

describe('UserAdministrationService', () => {
  const settings: Record<string, string> = {
    LDAP_USERS_DN: 'ou=People,dc=corp,dc=test',
    LDAP_GROUPS_DN: 'ou=Groups,dc=corp,dc=test',
    LDAP_PRIVILEGED_RESOURCE_GROUP: 'privileged-resource-users',
    LDAP_MANAGEMENT_GROUP: 'admins',
    LDAP_EMPLOYEE_GROUP: 'employees',
    LDAP_GRAFANA_GROUP: 'grafana-users',
  };
  const client = {
    bind: jest.fn(),
    unbind: jest.fn(),
    search: jest.fn(),
    add: jest.fn(),
    modify: jest.fn(),
    del: jest.fn(),
  };
  const ldapManagementCredentialService = {
    withClient: jest.fn((operation: (value: typeof client) => unknown) =>
      operation(client),
    ),
  };
  const auditService = {
    record: jest.fn(),
  };
  const accessSessionService = {
    closeUserSessions: jest.fn(),
  };
  const resourceService = {
    listAll: jest.fn(),
    listUserAccessPolicies: jest.fn(),
    replaceUserAccessPolicies: jest.fn(),
    deleteUserAccessPolicies: jest.fn(),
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
    auditService.record.mockResolvedValue(undefined);
    accessSessionService.closeUserSessions.mockResolvedValue(2);
    resourceService.listAll.mockResolvedValue(
      [
        {
          code: 'test-app',
          name: 'Тестовое приложение',
          active: true,
        },
        { code: 'grafana', name: 'Grafana', active: true },
        { code: 'admin-panel', name: 'Admin panel', active: true },
        { code: 'postgres-demo', name: 'PostgreSQL', active: true },
        { code: 'new-resource', name: 'New resource', active: true },
      ].map((resource) => ({
        accessAllowedCidrs: ['127.0.0.1/32'],
        accessTimezone: 'Europe/Moscow',
        accessStartHour: 0,
        accessEndHour: 24,
        accessAllowedWeekdays: [
          'Monday',
          'Tuesday',
          'Wednesday',
          'Thursday',
          'Friday',
          'Saturday',
          'Sunday',
        ],
        ...resource,
      })),
    );
    resourceService.listUserAccessPolicies.mockResolvedValue(new Map());
    resourceService.replaceUserAccessPolicies.mockResolvedValue(new Map());
    resourceService.deleteUserAccessPolicies.mockResolvedValue(undefined);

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
        {
          provide: LdapManagementCredentialService,
          useValue: ldapManagementCredentialService,
        },
        { provide: AuditService, useValue: auditService },
        { provide: AccessSessionService, useValue: accessSessionService },
        { provide: ResourceService, useValue: resourceService },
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
          firstName: 'Semen',
          middleName: 'Sergeevich',
          surname: 'Sidorov',
          resourceAccesses: [
            { resourceCode: 'test-app', accessLevel: 'standard' },
            { resourceCode: 'grafana', accessLevel: 'standard' },
          ],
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
        cn: 'Semen Sergeevich Sidorov',
        givenName: 'Semen',
        sn: 'Sidorov',
        displayName: 'Semen Sergeevich Sidorov',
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

  it('changes resource groups and creates the managed PostgreSQL group', async () => {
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
          return Promise.resolve({
            searchEntries: [employeeGroup, grafanaGroup],
          });
        }

        if (filter.includes('(cn=postgres-demo-editors)')) {
          return Promise.resolve({ searchEntries: [] });
        }

        return Promise.resolve({ searchEntries: [] });
      },
    );

    await expect(
      service.updateAccess(
        'petrov',
        {
          resourceAccesses: [
            { resourceCode: 'grafana', accessLevel: 'standard' },
            { resourceCode: 'postgres-demo', accessLevel: 'read_write' },
          ],
        },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'user',
            groups: ['admins'],
            canManageSystem: true,
          },
          ipAddress: '127.0.0.1',
        },
      ),
    ).resolves.toMatchObject({
      username: 'petrov',
      groups: ['grafana-users', 'postgres-demo-editors'],
      postgresAccess: 'read_write',
    });
    expect(client.add).toHaveBeenCalledWith(
      'cn=postgres-demo-editors,ou=Groups,dc=corp,dc=test',
      {
        objectClass: ['top', 'posixGroup'],
        cn: 'postgres-demo-editors',
        gidNumber: '24002',
      },
    );
    expect(client.modify).toHaveBeenCalledTimes(2);
    expect(accessSessionService.closeUserSessions).toHaveBeenCalledWith(
      'petrov',
    );
  });

  it('creates and assigns a managed LDAP group for a newly catalogued resource', async () => {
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

        return Promise.resolve({ searchEntries: [] });
      },
    );

    await expect(
      service.updateAccess(
        'petrov',
        {
          resourceAccesses: [
            { resourceCode: 'new-resource', accessLevel: 'standard' },
          ],
        },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'user',
            groups: ['admins'],
            canManageSystem: true,
          },
          ipAddress: '127.0.0.1',
        },
      ),
    ).resolves.toMatchObject({
      username: 'petrov',
      groups: ['resource-new-resource-users'],
      resourceAccesses: [
        { resourceCode: 'new-resource', accessLevel: 'standard' },
      ],
    });
    expect(client.add).toHaveBeenCalledWith(
      'cn=resource-new-resource-users,ou=Groups,dc=corp,dc=test',
      expect.objectContaining({
        objectClass: ['top', 'posixGroup'],
        cn: 'resource-new-resource-users',
      }),
    );
    expect(client.modify).toHaveBeenCalledTimes(1);
  });
});
