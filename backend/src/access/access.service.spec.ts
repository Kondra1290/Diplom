import { Test, TestingModule } from '@nestjs/testing';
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
import { WebResourceConnectorService } from './web-resource-connector.service';

describe('AccessService', () => {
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
  };
  const accessRequestService = {
    createPending: jest.fn(),
    setIdentity: jest.fn(),
    setStatus: jest.fn(),
  };
  const accessSessionService = {
    create: jest.fn(),
    getOwned: jest.fn(),
    getOwnedForResource: jest.fn(),
    closeOwnedResourceSessions: jest.fn(),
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

  beforeEach(async () => {
    jest.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AccessService,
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
        ip_address: 'unknown',
        requested_at: expect.any(String) as string,
      },
    });
    expect(vaultService.readSecret).not.toHaveBeenCalled();
    expect(accessRequestService.createPending).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({ code: 'test-app' }),
      'certificate-cn',
      'open_session',
      undefined,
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
      groups: ['password-manager-admins'],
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
        ip_address: '192.168.56.1',
        requested_at: expect.any(String) as string,
      },
    });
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
    ).rejects.toThrow('authentication failed');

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
