import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { ConflictException } from '@nestjs/common';
import { Change } from 'ldapts';

import { AccessSessionService } from '../access/access-session.service';
import { AuditService } from '../audit/audit.service';
import { DemoCertificateRegistryService } from '../auth/demo-certificate-registry.service';
import { HardwareTokenValidationService } from '../auth/hardware-token-validation.service';
import { LdapService } from '../ldap/ldap.service';
import { ResourceService } from '../resources/resource.service';
import { LdapManagementCredentialService } from './ldap-management-credential.service';
import { UserAdministrationService } from './user-administration.service';

describe('UserAdministrationService', () => {
  const settings: Record<string, string> = {
    LDAP_BASE_DN: 'dc=corp,dc=test',
    LDAP_USERS_DN: 'ou=People,dc=corp,dc=test',
    LDAP_GROUPS_DN: 'ou=Groups,dc=corp,dc=test',
    LDAP_PRIVILEGED_RESOURCE_GROUP: 'privileged-resource-users',
    LDAP_MANAGEMENT_GROUP: 'admins',
    LDAP_APPROVER_GROUP: 'access-approvers',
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
  const ldapService = {
    withReadClient: jest.fn((operation: (value: typeof client) => unknown) =>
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
    listUserResourceAssignments: jest.fn(),
    replaceUserAccessPolicies: jest.fn(),
    deleteUserAccessPolicies: jest.fn(),
  };
  const hardwareTokens = {
    hasBoundTokenForOwner: jest.fn(),
  };
  const demoCertificates = {
    hasBoundCertificateForUser: jest.fn(),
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
    resourceService.listUserResourceAssignments.mockResolvedValue(new Map());
    resourceService.replaceUserAccessPolicies.mockResolvedValue(new Map());
    resourceService.deleteUserAccessPolicies.mockResolvedValue(undefined);
    hardwareTokens.hasBoundTokenForOwner.mockResolvedValue(false);
    demoCertificates.hasBoundCertificateForUser.mockResolvedValue(false);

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
          provide: LdapService,
          useValue: ldapService,
        },
        {
          provide: LdapManagementCredentialService,
          useValue: ldapManagementCredentialService,
        },
        { provide: AuditService, useValue: auditService },
        { provide: AccessSessionService, useValue: accessSessionService },
        { provide: ResourceService, useValue: resourceService },
        {
          provide: HardwareTokenValidationService,
          useValue: hardwareTokens,
        },
        {
          provide: DemoCertificateRegistryService,
          useValue: demoCertificates,
        },
      ],
    }).compile();

    service = module.get(UserAdministrationService);
  });

  it('loads the administrative user list through the read-only LDAP client', async () => {
    client.search
      .mockResolvedValueOnce({
        searchEntries: [
          {
            dn: 'uid=ivanov,ou=People,dc=corp,dc=test',
            uid: 'ivanov',
            cn: 'Ivan Ivanov',
            displayName: 'Ivan Ivanov',
            sn: 'Ivanov',
          },
        ],
      })
      .mockResolvedValueOnce({ searchEntries: [employeeGroup] });

    await expect(service.list()).resolves.toEqual([
      expect.objectContaining({
        username: 'ivanov',
        groups: ['employees'],
        role: 'user',
        canManageSystem: false,
        canApproveAccess: false,
      }),
    ]);
    expect(ldapService.withReadClient).toHaveBeenCalledTimes(1);
    expect(ldapManagementCredentialService.withClient).not.toHaveBeenCalled();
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
            role: 'user',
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

  it('removes the last user from a required-member access group', async () => {
    const privilegedGroup = {
      dn: 'cn=privileged-resource-users,ou=Groups,dc=corp,dc=test',
      cn: 'privileged-resource-users',
      objectClass: ['top', 'groupOfNames'],
      member: ['uid=ivanov,ou=People,dc=corp,dc=test'],
    };
    client.search.mockImplementation(
      (_dn: string, options: { filter: unknown }) => {
        const filter = String(options.filter);

        if (filter.includes('(uid=ivanov)')) {
          return Promise.resolve({
            searchEntries: [
              {
                dn: 'uid=ivanov,ou=People,dc=corp,dc=test',
                uid: 'ivanov',
                cn: 'Ivan Ivanov',
                displayName: 'Ivan Ivanov',
                sn: 'Ivanov',
              },
            ],
          });
        }

        if (filter.includes('(member=uid=ivanov')) {
          return Promise.resolve({ searchEntries: [privilegedGroup] });
        }

        return Promise.resolve({ searchEntries: [] });
      },
    );

    await expect(
      service.updateAccess(
        'ivanov',
        { systemAdministrator: false, resourceAccesses: [] },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'admin',
            groups: ['admins'],
            canManageSystem: true,
          },
          ipAddress: '127.0.0.1',
        },
      ),
    ).resolves.toMatchObject({
      username: 'ivanov',
      groups: [],
      resourceAccesses: [],
    });

    const updateChanges = client.modify.mock.calls as Array<[string, Change]>;
    expect(updateChanges[0]?.[1]).toMatchObject({
      operation: 'replace',
      modification: {
        type: 'member',
        values: ['dc=corp,dc=test'],
      },
    });
    expect(resourceService.replaceUserAccessPolicies).toHaveBeenCalledWith(
      'ivanov',
      [],
      expect.any(Array),
      'admin1',
    );
  });

  it('closes sessions, removes memberships and deletes the LDAP entry', async () => {
    const singleMemberGroup = {
      ...employeeGroup,
      member: ['uid=petrov,ou=People,dc=corp,dc=test'],
    };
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
          return Promise.resolve({ searchEntries: [singleMemberGroup] });
        }

        return Promise.resolve({ searchEntries: [] });
      },
    );

    await expect(
      service.remove('petrov', {
        actor: {
          username: 'ivanov',
          displayName: 'Ivan Ivanov',
          role: 'user',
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
    const deletionChanges = client.modify.mock.calls as Array<[string, Change]>;
    expect(deletionChanges[0]?.[1]).toMatchObject({
      operation: 'replace',
      modification: {
        type: 'member',
        values: ['dc=corp,dc=test'],
      },
    });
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

  it('rejects deletion while an authentication method is bound', async () => {
    hardwareTokens.hasBoundTokenForOwner.mockResolvedValueOnce(true);

    await expect(
      service.remove('petrov', {
        actor: {
          username: 'ivanov',
          displayName: 'Ivan Ivanov',
          role: 'user',
          groups: ['privileged-resource-users'],
          canManageSystem: false,
        },
        ipAddress: '127.0.0.1',
      }),
    ).rejects.toBeInstanceOf(ConflictException);

    expect(client.del).not.toHaveBeenCalled();
  });

  it('terminates active sessions without changing user access', async () => {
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
      service.terminateSessions('petrov', {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          role: 'admin',
          groups: ['admins'],
          canManageSystem: true,
        },
        ipAddress: '127.0.0.1',
      }),
    ).resolves.toEqual({ closedSessions: 2 });

    expect(accessSessionService.closeUserSessions).toHaveBeenCalledWith(
      'petrov',
    );
    expect(client.modify).not.toHaveBeenCalled();
    expect(resourceService.replaceUserAccessPolicies).not.toHaveBeenCalled();
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'LDAP_USER_SESSIONS_TERMINATED',
        actorUsername: 'admin1',
        objectName: 'petrov',
      }),
    );
  });

  it('creates an additional system administrator through LDAP group membership', async () => {
    const administratorGroup = {
      dn: 'cn=admins,ou=Groups,dc=corp,dc=test',
      cn: 'admins',
      objectClass: ['top', 'groupOfNames'],
      member: ['uid=admin1,ou=People,dc=corp,dc=test'],
    };
    client.search.mockImplementation(
      (_dn: string, options: { filter: unknown }) => {
        const filter = String(options.filter);

        if (filter.includes('(uid=admin2)')) {
          return Promise.resolve({ searchEntries: [] });
        }

        if (filter.includes('(cn=admins)')) {
          return Promise.resolve({ searchEntries: [administratorGroup] });
        }

        return Promise.resolve({ searchEntries: [] });
      },
    );

    await expect(
      service.create(
        {
          username: 'admin2',
          firstName: 'Anna',
          surname: 'Adminova',
          systemAdministrator: true,
          resourceAccesses: [],
        },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'admin',
            groups: ['admins'],
            canManageSystem: true,
          },
          ipAddress: '127.0.0.1',
        },
      ),
    ).resolves.toMatchObject({
      username: 'admin2',
      groups: ['admins'],
      role: 'admin',
      canManageSystem: true,
      canApproveAccess: false,
    });

    expect(client.modify).toHaveBeenCalledTimes(1);
  });

  it('rejects creating a system administrator with protected resources', async () => {
    await expect(
      service.create(
        {
          username: 'admin2',
          firstName: 'Anna',
          surname: 'Adminova',
          systemAdministrator: true,
          resourceAccesses: [
            { resourceCode: 'grafana', accessLevel: 'standard' },
          ],
        },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'admin',
            groups: ['admins'],
            canManageSystem: true,
          },
          ipAddress: '127.0.0.1',
        },
      ),
    ).rejects.toThrow(
      'Системный администратор не может иметь доступ к защищённым ресурсам',
    );

    expect(ldapManagementCredentialService.withClient).not.toHaveBeenCalled();
    expect(client.add).not.toHaveBeenCalled();
  });

  it('rejects assigning protected resources to an existing system administrator', async () => {
    const administratorGroup = {
      dn: 'cn=admins,ou=Groups,dc=corp,dc=test',
      cn: 'admins',
      objectClass: ['top', 'groupOfNames'],
      member: ['uid=admin2,ou=People,dc=corp,dc=test'],
    };
    client.search.mockImplementation(
      (_dn: string, options: { filter: unknown }) => {
        const filter = String(options.filter);

        if (filter.includes('(uid=admin2)')) {
          return Promise.resolve({
            searchEntries: [
              {
                dn: 'uid=admin2,ou=People,dc=corp,dc=test',
                uid: 'admin2',
                cn: 'Anna Adminova',
                displayName: 'Anna Adminova',
                sn: 'Adminova',
              },
            ],
          });
        }

        if (filter.includes('(member=uid=admin2')) {
          return Promise.resolve({ searchEntries: [administratorGroup] });
        }

        return Promise.resolve({ searchEntries: [] });
      },
    );

    await expect(
      service.updateAccess(
        'admin2',
        {
          systemAdministrator: true,
          resourceAccesses: [
            { resourceCode: 'test-app', accessLevel: 'standard' },
          ],
        },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'admin',
            groups: ['admins'],
            canManageSystem: true,
          },
          ipAddress: '127.0.0.1',
        },
      ),
    ).rejects.toThrow(
      'Системный администратор не может иметь доступ к защищённым ресурсам',
    );

    expect(client.modify).not.toHaveBeenCalled();
    expect(resourceService.replaceUserAccessPolicies).not.toHaveBeenCalled();
  });

  it('changes resource groups and assigns the generic PostgreSQL resource group', async () => {
    resourceService.listUserResourceAssignments.mockResolvedValue(
      new Map([
        [
          'postgres-demo',
          {
            credentialReferenceId: 'petrov-reference',
            accessPolicy: {
              allowedCidrs: ['127.0.0.1/32'],
              timezone: 'Europe/Moscow',
              startHour: 0,
              endHour: 24,
              allowedWeekdays: [
                'Monday',
                'Tuesday',
                'Wednesday',
                'Thursday',
                'Friday',
                'Saturday',
                'Sunday',
              ],
            },
          },
        ],
      ]),
    );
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
            { resourceCode: 'postgres-demo', accessLevel: 'standard' },
          ],
        },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'admin',
            groups: ['admins'],
            canManageSystem: true,
          },
          ipAddress: '127.0.0.1',
        },
      ),
    ).resolves.toMatchObject({
      username: 'petrov',
      groups: ['grafana-users', 'resource-postgres-demo-users'],
      postgresAccess: 'none',
    });
    expect(client.add).toHaveBeenCalledWith(
      'cn=resource-postgres-demo-users,ou=Groups,dc=corp,dc=test',
      {
        objectClass: ['top', 'posixGroup'],
        cn: 'resource-postgres-demo-users',
        gidNumber: '39188',
      },
    );
    expect(client.modify).toHaveBeenCalledTimes(2);
    expect(accessSessionService.closeUserSessions).toHaveBeenCalledWith(
      'petrov',
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'LDAP_USER_RESOURCE_ACCESS_GRANTED',
        objectName: 'petrov:postgres-demo',
      }),
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'LDAP_USER_RESOURCE_ACCESS_REVOKED',
        objectName: 'petrov:test-app',
      }),
    );
  });

  it('preserves an existing assignment to a disabled resource while updating other access', async () => {
    const disabledGroup = {
      dn: 'cn=resource-disabled-users,ou=Groups,dc=corp,dc=test',
      cn: 'resource-disabled-users',
      objectClass: ['top', 'groupOfNames'],
      member: ['uid=petrov,ou=People,dc=corp,dc=test'],
    };
    resourceService.listAll.mockResolvedValue([
      {
        code: 'grafana',
        name: 'Grafana',
        active: true,
        accessAllowedCidrs: ['127.0.0.1/32'],
        accessTimezone: 'Europe/Moscow',
        accessStartHour: 0,
        accessEndHour: 24,
        accessAllowedWeekdays: ['Monday'],
      },
      {
        code: 'disabled',
        name: 'Disabled resource',
        active: false,
        accessAllowedCidrs: ['127.0.0.1/32'],
        accessTimezone: 'Europe/Moscow',
        accessStartHour: 0,
        accessEndHour: 24,
        accessAllowedWeekdays: ['Monday'],
      },
    ]);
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
            searchEntries: [grafanaGroup, disabledGroup],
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
            { resourceCode: 'grafana', accessLevel: 'standard' },
            { resourceCode: 'disabled', accessLevel: 'standard' },
          ],
        },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'admin',
            groups: ['admins'],
            canManageSystem: true,
          },
          ipAddress: '127.0.0.1',
        },
      ),
    ).resolves.toMatchObject({
      groups: ['grafana-users', 'resource-disabled-users'],
    });
    expect(client.modify).not.toHaveBeenCalled();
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
            role: 'admin',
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
