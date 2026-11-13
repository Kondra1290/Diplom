import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { AuditService } from '../audit/audit.service';
import { OpaService } from '../integrations/opa.service';
import { VaultService } from '../integrations/vault.service';
import { LdapService } from '../ldap/ldap.service';
import { ResourceService } from '../resources/resource.service';
import { AccessRequestService } from './access-request.service';
import { AccessSessionService } from './access-session.service';
import { AccessService } from './access.service';
import { DemoResourceConnectorService } from './demo-resource-connector.service';
import { GrafanaConnectorService } from './grafana-connector.service';
import { PostgresResourceConnectorService } from './postgres-resource-connector.service';
import { WebResourceConnectorService } from './web-resource-connector.service';
import { AccessApprovalService } from './access-approval.service';
import { VaultRotationService } from '../integrations/vault-rotation.service';
import { DataSource } from 'typeorm';
import { FormCookieConnectorService } from './form-cookie-connector.service';

describe('AccessService', () => {
  const resourceAccessPolicy = {
    accessAllowedCidrs: ['0.0.0.0/0', '::/0'],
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
  };
  const opaResourcePolicy = {
    timezone: resourceAccessPolicy.accessTimezone,
    start_hour: resourceAccessPolicy.accessStartHour,
    end_hour: resourceAccessPolicy.accessEndHour,
    allowed_weekdays: resourceAccessPolicy.accessAllowedWeekdays,
  };
  const opaUserPolicy = {
    timezone: 'Europe/Moscow',
    start_hour: 8,
    end_hour: 23,
    allowed_weekdays: ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'],
  };
  let service: AccessService;
  const opaService = {
    isAllowed: jest.fn(),
  };
  const vaultService = {
    readSecret: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };
  const auditService = {
    record: jest.fn(),
  };
  const resourceService = {
    findActiveByCode: jest.fn(),
    findUserAccessPolicy: jest.fn(),
    findUserCredentialReference: jest.fn(),
  };
  const accessRequestService = {
    createPending: jest.fn(),
    setIdentity: jest.fn(),
    setStatus: jest.fn(),
    setSessionDetails: jest.fn(),
    recordSessionActivity: jest.fn(),
  };
  const accessSessionService = {
    create: jest.fn(),
    getOwned: jest.fn(),
    getOwnedForResource: jest.fn(),
    getOwnedForConnector: jest.fn(),
    listOwned: jest.fn(),
    summarize: jest.fn(),
    closeOwnedResourceSessions: jest.fn(),
    closeOwnedConnectorSessions: jest.fn(),
    closeOwned: jest.fn(),
  };
  const webResourceConnectorService = {
    createSession: jest.fn(),
  };
  const grafanaConnectorService = {
    createSession: jest.fn(),
    proxy: jest.fn(),
  };
  const demoResourceConnectorService = {
    createSession: jest.fn(),
    proxy: jest.fn(),
  };
  const formCookieConnectorService = {
    createSession: jest.fn(),
    proxy: jest.fn(),
  };
  const postgresResourceConnectorService = {
    createSession: jest.fn(),
    listTables: jest.fn(),
    listObjects: jest.fn(),
    executeSql: jest.fn(),
    readTable: jest.fn(),
    insertRow: jest.fn(),
    updateRow: jest.fn(),
    deleteRow: jest.fn(),
  };
  const accessApprovalService = {
    create: jest.fn(),
    reserve: jest.fn(),
    commit: jest.fn(),
    release: jest.fn(),
  };
  const vaultRotationService = {
    writeCredential: jest.fn(),
    deleteCredential: jest.fn(),
  };
  const dataSource = {
    getRepository: jest.fn(() => ({
      findOne: jest.fn(),
      create: jest.fn((value: unknown) => value),
      save: jest.fn((value: unknown) => value),
    })),
  };

  beforeEach(async () => {
    jest.clearAllMocks();
    resourceService.findUserAccessPolicy.mockResolvedValue(undefined);
    resourceService.findUserCredentialReference.mockResolvedValue(undefined);

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AccessService,
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((_name: string, fallback: string) => fallback),
          },
        },
        {
          provide: OpaService,
          useValue: opaService,
        },
        {
          provide: VaultService,
          useValue: vaultService,
        },
        {
          provide: LdapService,
          useValue: ldapService,
        },
        {
          provide: AuditService,
          useValue: auditService,
        },
        {
          provide: ResourceService,
          useValue: resourceService,
        },
        {
          provide: AccessRequestService,
          useValue: accessRequestService,
        },
        {
          provide: AccessSessionService,
          useValue: accessSessionService,
        },
        {
          provide: WebResourceConnectorService,
          useValue: webResourceConnectorService,
        },
        {
          provide: GrafanaConnectorService,
          useValue: grafanaConnectorService,
        },
        {
          provide: DemoResourceConnectorService,
          useValue: demoResourceConnectorService,
        },
        {
          provide: FormCookieConnectorService,
          useValue: formCookieConnectorService,
        },
        {
          provide: PostgresResourceConnectorService,
          useValue: postgresResourceConnectorService,
        },
        {
          provide: AccessApprovalService,
          useValue: accessApprovalService,
        },
        {
          provide: VaultRotationService,
          useValue: vaultRotationService,
        },
        {
          provide: DataSource,
          useValue: dataSource,
        },
      ],
    }).compile();

    service = module.get<AccessService>(AccessService);
  });

  it('should be defined', () => {
    expect(service).toBeDefined();
  });

  it('uses LDAP identity for the OPA decision', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 1,
      code: 'test-app',
      allowedAction: 'open_session',
      vaultMount: 'secret',
      vaultPath: 'test-app',
      ...resourceAccessPolicy,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'ivanov',
      displayName: 'Иван Иванов',
      groups: ['employees'],
      role: 'user',
    });
    opaService.isAllowed.mockResolvedValue(false);

    const response = await service.requestAccess('certificate-cn', 'A100', {
      resource: 'test-app',
      action: 'open_session',
    });

    expect(response.allowed).toBe(false);
    expect(response.correlationId).toHaveLength(36);
    expect(response).toEqual(
      expect.objectContaining({
        reason: 'denied_by_policy',
      }),
    );

    expect(ldapService.findIdentity).toHaveBeenCalledWith('certificate-cn');
    expect(opaService.isAllowed).toHaveBeenCalledWith({
      user: {
        username: 'ivanov',
        role: 'user',
        groups: ['employees'],
      },
      resource: 'test-app',
      action: 'open_session',
      request: {
        requested_at: expect.any(String) as string,
      },
      policy: opaResourcePolicy,
      user_policy: opaUserPolicy,
    });
    expect(vaultService.readSecret).not.toHaveBeenCalled();
    expect(accessRequestService.createPending).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({ code: 'test-app' }),
      'certificate-cn',
      'open_session',
      undefined,
      'A100',
    );
    expect(accessRequestService.setStatus).toHaveBeenCalledWith(
      expect.any(String),
      'DENIED',
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'LDAP_IDENTITY_RESOLVED',
        actorUsername: 'ivanov',
        actorGroups: ['employees'],
      }),
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'OPA_DENY',
        resultCode: 'DENY',
      }),
    );
  });

  it('reads an allowed resource from its configured Vault path', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 1,
      code: 'test-app',
      allowedAction: 'open_session',
      vaultMount: 'secret',
      vaultPath: 'applications/test-app',
      connectorType: 'http_basic',
      targetUrl: 'https://192.168.56.11:8443/test-app/',
      sessionTtlSeconds: 300,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin',
      displayName: 'Administrator',
      groups: ['privileged-resource-users'],
      role: 'admin',
    });
    opaService.isAllowed.mockResolvedValue(true);
    const rawSecret = {
      username: 'service-user',
      password: 'secret-value',
    };
    vaultService.readSecret.mockResolvedValue(rawSecret);
    webResourceConnectorService.createSession.mockResolvedValue({
      kind: 'static-content',
      response: {
        body: Buffer.from('<h1>Protected</h1>'),
        contentType: 'text/html',
      },
    });
    accessSessionService.create.mockReturnValue({
      sessionId: '59e66f5d-e101-4d35-b80f-3a5357f9bed3',
      expiresAt: '2026-07-31T12:05:00.000Z',
      launchUrl:
        '/access/sessions/59e66f5d-e101-4d35-b80f-3a5357f9bed3/content',
    });

    const response = await service.requestAccess('admin', 'A200', {
      resource: 'test-app',
      action: 'open_session',
    });

    expect(response.allowed).toBe(true);
    expect(vaultService.readSecret).toHaveBeenCalledWith(
      'applications/test-app',
      'secret',
    );
    expect(accessRequestService.setStatus).toHaveBeenLastCalledWith(
      expect.any(String),
      'ACTIVE',
    );
    expect(webResourceConnectorService.createSession).toHaveBeenCalledWith(
      expect.objectContaining({ code: 'test-app' }),
      expect.any(Object),
    );
    expect(rawSecret).not.toHaveProperty('username');
    expect(rawSecret).not.toHaveProperty('password');
    expect(accessSessionService.create).toHaveBeenCalledWith(
      expect.any(String),
      expect.any(String),
      expect.objectContaining({ code: 'test-app' }),
      expect.objectContaining({ kind: 'static-content' }),
    );
    expect(response).toMatchObject({
      allowed: true,
      resource: 'test-app',
      session: {
        sessionId: '59e66f5d-e101-4d35-b80f-3a5357f9bed3',
      },
    });
    expect(response).not.toHaveProperty('secret');
  });

  it('consumes an approval only after the resource session is created', async () => {
    const reservation = {
      approvalId: '00000000-0000-4000-8000-000000000010',
      reservationId: '00000000-0000-4000-8000-000000000011',
      expiresAt: new Date(Date.now() + 60_000),
    };
    resourceService.findActiveByCode.mockResolvedValue({
      id: 1,
      code: 'approved-app',
      allowedAction: 'open_session',
      approvalRequired: true,
      vaultMount: 'secret',
      vaultPath: 'approved-app',
      connectorType: 'http_basic',
      targetUrl: 'https://192.168.56.11:8443/approved-app/',
      sessionTtlSeconds: 300,
      ...resourceAccessPolicy,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['approved-app-users'],
      role: 'user',
      canManageSystem: false,
    });
    opaService.isAllowed.mockResolvedValue(true);
    vaultService.readSecret.mockResolvedValue({
      username: 'service-user',
      password: 'secret-value',
    });
    webResourceConnectorService.createSession.mockResolvedValue({
      kind: 'static-content',
      response: { body: Buffer.from('ok'), contentType: 'text/plain' },
    });
    accessSessionService.create.mockReturnValue({
      sessionId: '00000000-0000-4000-8000-000000000012',
      expiresAt: '2026-11-13T12:05:00.000Z',
      launchUrl:
        '/access/sessions/00000000-0000-4000-8000-000000000012/content',
    });
    accessApprovalService.reserve.mockResolvedValue(reservation);
    accessApprovalService.commit.mockResolvedValue(undefined);

    await expect(
      service.requestAccess('petrov', 'A300', {
        resource: 'approved-app',
        action: 'open_session',
        approvalId: reservation.approvalId,
      }),
    ).resolves.toMatchObject({ allowed: true });

    expect(accessApprovalService.reserve).toHaveBeenCalledWith(
      reservation.approvalId,
      'petrov',
      'approved-app',
    );
    expect(accessApprovalService.commit).toHaveBeenCalledWith(
      reservation,
      'petrov',
      'approved-app',
    );
    expect(accessApprovalService.release).not.toHaveBeenCalled();
    expect(
      accessSessionService.create.mock.invocationCallOrder[0],
    ).toBeLessThan(accessApprovalService.commit.mock.invocationCallOrder[0]);
  });

  it('releases an approval reservation when the connector fails', async () => {
    const reservation = {
      approvalId: '00000000-0000-4000-8000-000000000020',
      reservationId: '00000000-0000-4000-8000-000000000021',
      expiresAt: new Date(Date.now() + 60_000),
    };
    resourceService.findActiveByCode.mockResolvedValue({
      id: 1,
      code: 'failing-app',
      allowedAction: 'open_session',
      approvalRequired: true,
      vaultMount: 'secret',
      vaultPath: 'failing-app',
      connectorType: 'http_basic',
      targetUrl: 'https://192.168.56.11:8443/failing-app/',
      sessionTtlSeconds: 300,
      ...resourceAccessPolicy,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['failing-app-users'],
      role: 'user',
      canManageSystem: false,
    });
    opaService.isAllowed.mockResolvedValue(true);
    vaultService.readSecret.mockResolvedValue({
      username: 'service-user',
      password: 'secret-value',
    });
    webResourceConnectorService.createSession.mockRejectedValueOnce(
      new Error('Target is unavailable'),
    );
    accessApprovalService.reserve.mockResolvedValue(reservation);
    accessApprovalService.release.mockResolvedValue(true);

    await expect(
      service.requestAccess('petrov', 'A300', {
        resource: 'failing-app',
        action: 'open_session',
        approvalId: reservation.approvalId,
      }),
    ).rejects.toThrow();

    expect(accessApprovalService.commit).not.toHaveBeenCalled();
    expect(accessApprovalService.release).toHaveBeenCalledWith(
      reservation,
      'petrov',
      'failing-app',
    );
    expect(accessSessionService.create).not.toHaveBeenCalled();
  });

  it('uses the Grafana connector for a Grafana resource', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 3,
      code: 'grafana',
      allowedAction: 'open_session',
      vaultMount: 'secret',
      vaultPath: 'grafana',
      connectorType: 'grafana_basic_proxy',
      targetUrl: 'https://192.168.56.11:8443/grafana/',
      sessionTtlSeconds: 300,
      ...resourceAccessPolicy,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['grafana-users'],
      role: 'user',
    });
    opaService.isAllowed.mockResolvedValue(true);
    vaultService.readSecret.mockResolvedValue({
      username: 'pm-broker-viewer',
      password: 'secret-value',
    });
    grafanaConnectorService.createSession.mockResolvedValue({
      kind: 'grafana-cookie',
      cookie: Buffer.from('grafana_session=opaque'),
    });
    accessSessionService.create.mockReturnValue({
      sessionId: '59e66f5d-e101-4d35-b80f-3a5357f9bed3',
      expiresAt: '2026-07-31T12:05:00.000Z',
      launchUrl: '/grafana/',
    });

    await expect(
      service.requestAccess(
        'petrov',
        'A300',
        { resource: 'grafana', action: 'open_session' },
        '::ffff:192.168.56.1',
      ),
    ).resolves.toMatchObject({
      allowed: true,
      resource: 'grafana',
      session: { launchUrl: '/grafana/' },
    });
    expect(grafanaConnectorService.createSession).toHaveBeenCalledWith(
      expect.objectContaining({ code: 'grafana' }),
      expect.any(Object),
    );
    expect(webResourceConnectorService.createSession).not.toHaveBeenCalled();
    expect(opaService.isAllowed).toHaveBeenCalledWith({
      user: {
        username: 'petrov',
        role: 'user',
        groups: ['grafana-users'],
      },
      resource: 'grafana',
      action: 'open_session',
      request: {
        requested_at: expect.any(String) as string,
      },
      policy: opaResourcePolicy,
      user_policy: opaUserPolicy,
    });
  });

  it('denies protected resource access to a system management identity', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 1,
      code: 'test-app',
      allowedAction: 'open_session',
      vaultMount: 'secret',
      vaultPath: 'test-app',
      ...resourceAccessPolicy,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      displayName: 'Admin User',
      groups: ['admins', 'employees'],
      role: 'user',
      canManageSystem: true,
    });

    await expect(
      service.requestAccess('admin1', 'A101', {
        resource: 'test-app',
        action: 'open_session',
      }),
    ).resolves.toMatchObject({
      allowed: false,
      reason: 'denied_by_policy',
    });

    expect(opaService.isAllowed).not.toHaveBeenCalled();
    expect(vaultService.readSecret).not.toHaveBeenCalled();
    expect(accessRequestService.setStatus).toHaveBeenCalledWith(
      expect.any(String),
      'DENIED',
    );
  });

  it('selects a certificate identity-specific PostgreSQL role secret', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 4,
      code: 'postgres-demo',
      allowedAction: 'open_session',
      vaultMount: 'secret',
      vaultPath: 'postgres-demo',
      connectorType: 'postgres_broker',
      targetUrl: 'postgresql://127.0.0.1:5433/protected_resource_demo',
      sessionTtlSeconds: 300,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees', 'postgres-demo-editors'],
      role: 'user',
    });
    resourceService.findUserCredentialReference.mockResolvedValue({
      id: 'b651f73b-f371-440a-bd14-87f51a0bfaf6',
      label: 'PostgreSQL — учётная запись petrov',
      vaultMount: 'secret',
      vaultPath: 'postgres-demo/petrov',
      ownerUsername: 'petrov',
      connectorType: 'postgres_broker',
      targetUrl: 'postgresql://127.0.0.1:5433/protected_resource_demo',
      active: true,
    });
    opaService.isAllowed.mockResolvedValue(true);
    vaultService.readSecret.mockResolvedValue({
      username: 'petrov',
      password: 'secret-value',
    });
    postgresResourceConnectorService.createSession.mockResolvedValue({
      kind: 'postgres-client',
      client: {},
      databaseRole: 'petrov',
      accessMode: 'read_only',
    });
    accessSessionService.create.mockReturnValue({
      sessionId: '59e66f5d-e101-4d35-b80f-3a5357f9bed3',
      expiresAt: '2026-08-11T12:05:00.000Z',
      launchUrl: '/postgres/59e66f5d-e101-4d35-b80f-3a5357f9bed3/',
    });

    await expect(
      service.requestAccess('petrov', 'A325', {
        resource: 'postgres-demo',
        action: 'open_session',
      }),
    ).resolves.toMatchObject({
      allowed: true,
      resource: 'postgres-demo',
      session: {
        launchUrl: '/postgres/59e66f5d-e101-4d35-b80f-3a5357f9bed3/',
      },
    });
    expect(vaultService.readSecret).toHaveBeenCalledWith(
      'postgres-demo/petrov',
      'secret',
    );
    expect(postgresResourceConnectorService.createSession).toHaveBeenCalledWith(
      expect.objectContaining({ code: 'postgres-demo' }),
      'petrov',
      ['employees', 'postgres-demo-editors'],
      expect.any(Object),
    );
    expect(webResourceConnectorService.createSession).not.toHaveBeenCalled();
    expect(grafanaConnectorService.createSession).not.toHaveBeenCalled();
    expect(demoResourceConnectorService.createSession).not.toHaveBeenCalled();
  });

  it('uses the root Vault secret only for the dedicated PostgreSQL superuser profile', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 8,
      code: 'postgres-superuser-test',
      allowedAction: 'open_session',
      vaultMount: 'secret',
      vaultPath: 'resources/privileged-postgres',
      connectorType: 'postgres_broker',
      targetUrl: 'postgresql://127.0.0.1:5433/protected_resource_demo',
      sessionTtlSeconds: 300,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'target-admin-tester',
      displayName: 'Target Admin Tester',
      groups: ['resource-postgres-superuser-test-users'],
      role: 'user',
    });
    opaService.isAllowed.mockResolvedValue(true);
    vaultService.readSecret.mockResolvedValue({
      username: 'postgres',
      password: 'secret-value',
    });
    postgresResourceConnectorService.createSession.mockResolvedValue({
      kind: 'postgres-client',
      client: {},
      databaseRole: 'postgres',
      accessMode: 'read_write',
    });
    accessSessionService.create.mockReturnValue({
      sessionId: '9c43eb28-c72e-4f96-a4f5-e9cfda9b0b51',
      expiresAt: '2026-08-14T12:05:00.000Z',
      launchUrl: '/postgres/9c43eb28-c72e-4f96-a4f5-e9cfda9b0b51/',
    });

    await expect(
      service.requestAccess('target-admin-tester', 'A900', {
        resource: 'postgres-superuser-test',
        action: 'open_session',
      }),
    ).resolves.toMatchObject({
      allowed: true,
      resource: 'postgres-superuser-test',
    });
    expect(vaultService.readSecret).toHaveBeenCalledWith(
      'resources/privileged-postgres',
      'secret',
    );
    expect(postgresResourceConnectorService.createSession).toHaveBeenCalledWith(
      expect.objectContaining({ code: 'postgres-superuser-test' }),
      'target-admin-tester',
      ['resource-postgres-superuser-test-users'],
      expect.any(Object),
    );
  });

  it('closes and rejects an existing session after the resource is disabled', async () => {
    const session = {
      id: '59e66f5d-e101-4d35-b80f-3a5357f9bed3',
      owner: 'petrov-owner',
      correlationId: 'grafana-correlation',
      resource: { code: 'grafana' },
      targetSession: {
        kind: 'grafana-cookie',
        cookie: Buffer.from('grafana_session=opaque'),
      },
      expiresAt: new Date('2026-08-11T20:00:00Z'),
    };
    accessSessionService.getOwnedForConnector.mockResolvedValue(session);
    resourceService.findActiveByCode.mockRejectedValue(
      new Error('resource disabled'),
    );
    accessSessionService.closeOwned.mockResolvedValue(undefined);

    await expect(
      service.proxyGrafana('petrov', 'A300', {
        method: 'GET',
        path: '/',
        query: '',
        headers: {},
        body: undefined,
      }),
    ).rejects.toThrow('Ресурс отключён администратором системы');

    expect(accessSessionService.closeOwned).toHaveBeenCalledWith(
      session.id,
      '6:petrov:A300',
    );
    expect(grafanaConnectorService.proxy).not.toHaveBeenCalled();
  });

  it('rechecks LDAP and OPA and closes a session after access is removed', async () => {
    const session = {
      id: '59e66f5d-e101-4d35-b80f-3a5357f9bed3',
      owner: '6:petrov:A300',
      correlationId: 'grafana-correlation',
      resource: { code: 'grafana' },
      targetSession: {
        kind: 'grafana-cookie',
        cookie: Buffer.from('grafana_session=opaque'),
      },
      expiresAt: new Date('2026-08-14T20:00:00Z'),
      authorizationValidUntil: 0,
    };
    accessSessionService.getOwnedForConnector.mockResolvedValue(session);
    resourceService.findActiveByCode.mockResolvedValue({
      code: 'grafana',
      allowedAction: 'open_session',
      ...resourceAccessPolicy,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees'],
      role: 'user',
      canManageSystem: false,
    });
    opaService.isAllowed.mockResolvedValue(false);
    accessSessionService.closeOwned.mockResolvedValue(undefined);

    await expect(
      service.proxyGrafana(
        'petrov',
        'A300',
        {
          method: 'GET',
          path: '/',
          query: '',
          headers: {},
          body: undefined,
        },
        '::ffff:192.168.56.1',
      ),
    ).rejects.toThrow('Права доступа для активной сессии изменились');

    expect(ldapService.findIdentity).toHaveBeenCalledWith('petrov');
    expect(opaService.isAllowed).toHaveBeenCalledWith({
      user: {
        username: 'petrov',
        role: 'user',
        groups: ['employees'],
      },
      resource: 'grafana',
      action: 'open_session',
      request: {
        requested_at: expect.any(String) as string,
      },
      policy: opaResourcePolicy,
      user_policy: opaUserPolicy,
    });
    expect(accessSessionService.closeOwned).toHaveBeenCalledWith(
      session.id,
      '6:petrov:A300',
    );
    expect(grafanaConnectorService.proxy).not.toHaveBeenCalled();
  });

  it('restores only active sessions bound to the same certificate owner', async () => {
    const activeSession = {
      id: '59e66f5d-e101-4d35-b80f-3a5357f9bed3',
      owner: '6:petrov:A300',
      correlationId: 'postgres-correlation',
      resource: { code: 'postgres-demo' },
      targetSession: {
        kind: 'postgres-client',
        client: {},
        databaseRole: 'petrov',
        accessMode: 'read_only',
      },
      expiresAt: new Date('2026-08-11T21:00:00Z'),
    };
    accessSessionService.listOwned.mockResolvedValue([activeSession]);
    accessSessionService.summarize.mockReturnValue({
      sessionId: activeSession.id,
      expiresAt: activeSession.expiresAt.toISOString(),
      launchUrl: `/postgres/${activeSession.id}/`,
    });
    resourceService.findActiveByCode.mockResolvedValue({
      code: 'postgres-demo',
      allowedAction: 'open_session',
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['postgres-demo-editors'],
      role: 'user',
      canManageSystem: false,
    });
    opaService.isAllowed.mockResolvedValue(true);

    await expect(service.listActiveSessions('petrov', 'A300')).resolves.toEqual(
      [
        {
          correlationId: 'postgres-correlation',
          resource: 'postgres-demo',
          session: {
            sessionId: activeSession.id,
            expiresAt: activeSession.expiresAt.toISOString(),
            launchUrl: `/postgres/${activeSession.id}/`,
          },
        },
      ],
    );
    expect(accessSessionService.listOwned).toHaveBeenCalledWith(
      '6:petrov:A300',
    );
  });

  it('exchanges demo credentials for an upstream cookie session', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 1,
      code: 'test-app',
      allowedAction: 'open_session',
      vaultMount: 'secret',
      vaultPath: 'test-app',
      connectorType: 'demo_cookie_proxy',
      targetUrl: 'https://192.168.56.11:8443/test-app/',
      sessionTtlSeconds: 300,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees'],
      role: 'user',
    });
    opaService.isAllowed.mockResolvedValue(true);
    vaultService.readSecret.mockResolvedValue({
      username: 'demo-test',
      password: 'secret-value',
    });
    demoResourceConnectorService.createSession.mockResolvedValue({
      kind: 'demo-cookie',
      cookie: Buffer.from('demo_session=opaque'),
    });
    accessSessionService.create.mockReturnValue({
      sessionId: '59e66f5d-e101-4d35-b80f-3a5357f9bed3',
      expiresAt: '2026-08-11T12:05:00.000Z',
      launchUrl: '/demo/59e66f5d-e101-4d35-b80f-3a5357f9bed3/',
    });

    await expect(
      service.requestAccess('petrov', 'A350', {
        resource: 'test-app',
        action: 'open_session',
      }),
    ).resolves.toMatchObject({
      allowed: true,
      resource: 'test-app',
      session: {
        launchUrl: '/demo/59e66f5d-e101-4d35-b80f-3a5357f9bed3/',
      },
    });
    expect(demoResourceConnectorService.createSession).toHaveBeenCalledWith(
      expect.objectContaining({ code: 'test-app' }),
      expect.any(Object),
    );
    expect(webResourceConnectorService.createSession).not.toHaveBeenCalled();
    expect(grafanaConnectorService.createSession).not.toHaveBeenCalled();
  });

  it('does not create a session when the target rejects authentication', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 1,
      code: 'test-app',
      allowedAction: 'open_session',
      vaultMount: 'secret',
      vaultPath: 'test-app',
      connectorType: 'http_basic',
      targetUrl: 'https://192.168.56.11:8443/test-app/',
      sessionTtlSeconds: 300,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees'],
      role: 'user',
    });
    opaService.isAllowed.mockResolvedValue(true);
    vaultService.readSecret.mockResolvedValue({
      username: 'service-user',
      password: 'wrong-value',
    });
    webResourceConnectorService.createSession.mockRejectedValue(
      new Error('authentication failed'),
    );

    await expect(
      service.requestAccess('petrov', 'A400', {
        resource: 'test-app',
        action: 'open_session',
      }),
    ).rejects.toMatchObject({
      status: 502,
      response: {
        code: 'RESOURCE_AUTH_FAILED',
        scope: 'RESOURCE',
        retryable: false,
        resource: 'test-app',
        message: 'Ресурс доступен, но отклонил служебную аутентификацию',
      },
    });

    expect(accessSessionService.create).not.toHaveBeenCalled();
    expect(accessRequestService.setStatus).toHaveBeenCalledWith(
      expect.any(String),
      'ERROR',
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'TARGET_AUTH_FAILED',
        resultCode: 'ERROR',
      }),
    );
  });
});
