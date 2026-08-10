import { Test, TestingModule } from '@nestjs/testing';
import { AuditService } from '../audit/audit.service';
import { OpaService } from '../integrations/opa.service';
import { VaultService } from '../integrations/vault.service';
import { LdapService } from '../ldap/ldap.service';
import { ResourceService } from '../resources/resource.service';
import { AccessRequestService } from './access-request.service';
import { AccessSessionService } from './access-session.service';
import { AccessService } from './access.service';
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
    verifyAccess: jest.fn(),
    fetchResource: jest.fn(),
  };
  const grafanaConnectorService = {
    verifyAccess: jest.fn(),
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
      targetUrl: 'http://192.168.56.11:8080/test-app/',
      sessionTtlSeconds: 300,
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin',
      displayName: 'Administrator',
      groups: ['password-manager-admins'],
      role: 'admin',
    });
    opaService.isAllowed.mockResolvedValue(true);
    vaultService.readSecret.mockResolvedValue({
      username: 'service-user',
      password: 'secret-value',
    });
    webResourceConnectorService.verifyAccess.mockResolvedValue(undefined);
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
    expect(webResourceConnectorService.verifyAccess).toHaveBeenCalledWith(
      expect.objectContaining({ code: 'test-app' }),
      { username: 'service-user', password: 'secret-value' },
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
      targetUrl: 'http://192.168.56.11:3000/',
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
    grafanaConnectorService.verifyAccess.mockResolvedValue(undefined);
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
    expect(grafanaConnectorService.verifyAccess).toHaveBeenCalledWith(
      expect.objectContaining({ code: 'grafana' }),
      { username: 'pm-broker-viewer', password: 'secret-value' },
    );
    expect(webResourceConnectorService.verifyAccess).not.toHaveBeenCalled();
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

  it('does not create a session when the target rejects authentication', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 1,
      code: 'test-app',
      allowedAction: 'open_session',
      vaultMount: 'secret',
      vaultPath: 'test-app',
      connectorType: 'http_basic',
      targetUrl: 'http://192.168.56.11:8080/test-app/',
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
    webResourceConnectorService.verifyAccess.mockRejectedValue(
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
