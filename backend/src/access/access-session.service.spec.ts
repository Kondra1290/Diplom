import { Resource } from '../resources/resource.entity';
import type { ExpiredTokenPresenceSession } from '../auth/trusted-device-access.service';
import { AccessRequestService } from './access-request.service';
import { AccessSessionService } from './access-session.service';
import { DemoResourceConnectorService } from './demo-resource-connector.service';
import { FormCookieConnectorService } from './form-cookie-connector.service';

describe('AccessSessionService', () => {
  const accessRequestService = {
    finalizeActiveSession: jest.fn(),
  };
  const demoResourceConnectorService = {
    closeSession: jest.fn(),
  };
  const formCookieConnectorService = {
    closeSession: jest.fn(),
  };

  beforeEach(() => {
    jest.clearAllMocks();
    accessRequestService.finalizeActiveSession.mockResolvedValue(undefined);
    demoResourceConnectorService.closeSession.mockResolvedValue(undefined);
    formCookieConnectorService.closeSession.mockResolvedValue(undefined);
  });

  it('stores no password and wipes an upstream cookie when closing', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
    );
    const cookie = Buffer.from('grafana_session=opaque');
    const summary = service.create(
      'petrov:serial-a1',
      'correlation-id',
      {
        code: 'grafana',
        connectorType: 'grafana_basic_proxy',
        sessionTtlSeconds: 300,
      } as Resource,
      { kind: 'grafana-cookie', cookie },
    );

    const active = await service.getOwned(
      summary.sessionId,
      'petrov:serial-a1',
    );
    expect(active).not.toHaveProperty('credentials');
    expect(active).not.toHaveProperty('password');
    expect(active.authorizationValidUntil).toBe(0);

    await service.closeOwned(summary.sessionId, 'petrov:serial-a1');

    expect(cookie.every((value) => value === 0)).toBe(true);
    expect(accessRequestService.finalizeActiveSession).toHaveBeenCalledWith(
      'correlation-id',
      'SESSION_CLOSED',
    );
    await service.onModuleDestroy();
  });

  it('keeps an explicitly unlimited session until it is closed', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
    );
    const summary = service.create(
      'petrov:serial-a1',
      'unlimited-correlation',
      {
        code: 'reports',
        connectorType: 'static-content',
        sessionTtlSeconds: 0,
      } as Resource,
      {
        kind: 'static-content',
        response: { body: Buffer.from('ok'), contentType: 'text/plain' },
      },
    );

    expect(summary.expiresAt).toBeNull();
    await expect(
      service.getOwned(summary.sessionId, 'petrov:serial-a1'),
    ).resolves.toMatchObject({ expiresAt: null });
    await service.closeOwned(summary.sessionId, 'petrov:serial-a1');
    await service.onModuleDestroy();
  });

  it('logs out and wipes an upstream demo cookie when closing', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
    );
    const cookie = Buffer.from('demo_session=opaque');
    const resource = {
      code: 'test-app',
      connectorType: 'demo_cookie_proxy',
      sessionTtlSeconds: 300,
    } as Resource;
    const targetSession = { kind: 'demo-cookie' as const, cookie };
    const summary = service.create(
      'petrov:serial-a1',
      'correlation-id',
      resource,
      targetSession,
    );

    expect(summary.launchUrl).toBe(`/demo/${summary.sessionId}/`);
    await service.closeOwned(summary.sessionId, 'petrov:serial-a1');

    expect(demoResourceConnectorService.closeSession).toHaveBeenCalledWith(
      resource,
      targetSession,
    );
    expect(cookie.every((value) => value === 0)).toBe(true);
    await service.onModuleDestroy();
  });

  it('creates a certificate-bound launch URL for a PostgreSQL session', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
    );
    const end = jest.fn().mockResolvedValue(undefined);
    const summary = service.create(
      '6:petrov:AA11',
      'postgres-correlation',
      {
        code: 'postgres-demo',
        connectorType: 'postgres_broker',
        sessionTtlSeconds: 300,
      } as Resource,
      {
        kind: 'postgres-client',
        client: {
          connectionParameters: { password: null },
          end,
        } as never,
        databaseRole: 'petrov',
        accessMode: 'read_only',
      },
    );

    expect(summary.launchUrl).toBe(`/postgres/${summary.sessionId}/`);
    await service.closeOwned(summary.sessionId, '6:petrov:AA11');
    expect(end).toHaveBeenCalledTimes(1);
    await service.onModuleDestroy();
  });

  it('creates an SSH launch URL and closes the backend SSH client', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
    );
    const end = jest.fn();
    const destroy = jest.fn();
    const summary = service.create(
      '6:petrov:AA11',
      'ssh-correlation',
      {
        code: 'linux-server',
        connectorType: 'ssh_broker',
        sessionTtlSeconds: 300,
      } as Resource,
      {
        kind: 'ssh-client',
        client: { end } as never,
        shell: { end, destroy } as never,
        username: 'petrov',
        serverHost: '192.168.56.11',
        serverPort: 22,
      },
    );

    expect(summary.launchUrl).toBe(`/ssh/${summary.sessionId}/`);
    await service.closeOwned(summary.sessionId, '6:petrov:AA11');
    expect(end).toHaveBeenCalledTimes(2);
    expect(destroy).toHaveBeenCalledTimes(1);
    await service.onModuleDestroy();
  });

  it('logs out and wipes a configurable connector cookie when closing', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
      formCookieConnectorService as unknown as FormCookieConnectorService,
    );
    const cookie = Buffer.from('reports_session=opaque');
    const resource = {
      code: 'reports',
      connectorType: 'form_cookie_proxy',
      sessionTtlSeconds: 300,
    } as Resource;
    const targetSession = { kind: 'form-cookie' as const, cookie };
    const summary = service.create(
      '6:petrov:AA11',
      'connector-correlation',
      resource,
      targetSession,
    );

    expect(summary.launchUrl).toBe(`/connector/${summary.sessionId}/`);
    await service.closeOwned(summary.sessionId, '6:petrov:AA11');

    expect(formCookieConnectorService.closeSession).toHaveBeenCalledWith(
      resource,
      targetSession,
    );
    expect(cookie.every((value) => value === 0)).toBe(true);
    await service.onModuleDestroy();
  });

  it('keeps only one Grafana connector session per certificate owner', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
    );
    const ordinaryCookie = Buffer.from('grafana_session=ordinary');
    const adminCookie = Buffer.from('grafana_session=admin');

    service.create(
      '6:petrov:AA11',
      'ordinary-correlation',
      {
        code: 'grafana',
        connectorType: 'grafana_basic_proxy',
        sessionTtlSeconds: 300,
      } as Resource,
      { kind: 'grafana-cookie', cookie: ordinaryCookie },
    );

    await service.closeOwnedConnectorSessions(
      '6:petrov:AA11',
      'grafana_basic_proxy',
    );

    const adminSummary = service.create(
      '6:petrov:AA11',
      'admin-correlation',
      {
        code: 'grafana-admin-test',
        connectorType: 'grafana_basic_proxy',
        sessionTtlSeconds: 300,
      } as Resource,
      { kind: 'grafana-cookie', cookie: adminCookie },
    );
    const active = await service.getOwnedForConnector(
      '6:petrov:AA11',
      'grafana_basic_proxy',
    );

    expect(active.id).toBe(adminSummary.sessionId);
    expect(active.resource.code).toBe('grafana-admin-test');
    expect(ordinaryCookie.every((value) => value === 0)).toBe(true);
    await service.onModuleDestroy();
  });

  it('lists only sessions owned by the requesting certificate', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
    );
    const resource = {
      code: 'test-app',
      connectorType: 'static-content',
      sessionTtlSeconds: 300,
    } as Resource;
    service.create('6:petrov:AA11', 'petrov-correlation', resource, {
      kind: 'static-content',
      response: { body: Buffer.from('petrov'), contentType: 'text/plain' },
    });
    service.create('6:ivanov:BB22', 'ivanov-correlation', resource, {
      kind: 'static-content',
      response: { body: Buffer.from('ivanov'), contentType: 'text/plain' },
    });

    const sessions = await service.listOwned('6:petrov:AA11');
    expect(sessions).toHaveLength(1);
    expect(sessions[0].correlationId).toBe('petrov-correlation');
    await service.onModuleDestroy();
  });

  it('closes every active session owned by a deleted LDAP user', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
    );
    const petrovCookie = Buffer.from('demo_session=petrov');
    const ivanovCookie = Buffer.from('demo_session=ivanov');
    const resource = {
      code: 'test-app',
      connectorType: 'demo_cookie_proxy',
      sessionTtlSeconds: 300,
    } as Resource;

    service.create('6:Petrov:AA11', 'petrov-correlation', resource, {
      kind: 'demo-cookie',
      cookie: petrovCookie,
    });
    service.create('6:ivanov:BB22', 'ivanov-correlation', resource, {
      kind: 'demo-cookie',
      cookie: ivanovCookie,
    });

    await expect(service.closeUserSessions('petrov')).resolves.toBe(1);
    expect(petrovCookie.every((value) => value === 0)).toBe(true);
    expect(ivanovCookie.every((value) => value === 0)).toBe(false);
    expect(accessRequestService.finalizeActiveSession).toHaveBeenCalledWith(
      'petrov-correlation',
      'SESSION_CLOSED',
    );
    expect(accessRequestService.finalizeActiveSession).not.toHaveBeenCalledWith(
      'ivanov-correlation',
      expect.anything(),
    );
    await service.onModuleDestroy();
  });

  it('closes only resource sessions bound to an expired authentication session', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
    );
    const resource = {
      code: 'reports',
      connectorType: 'static-content',
      sessionTtlSeconds: 300,
    } as Resource;
    const expiredBody = Buffer.from('expired');
    const activeBody = Buffer.from('active');
    service.create(
      '6:petrov:AA11',
      'expired-correlation',
      resource,
      {
        kind: 'static-content',
        response: { body: expiredBody, contentType: 'text/plain' },
      },
      'authentication-session-1',
    );
    const active = service.create(
      '6:petrov:AA11',
      'active-correlation',
      resource,
      {
        kind: 'static-content',
        response: { body: activeBody, contentType: 'text/plain' },
      },
      'authentication-session-2',
    );

    await expect(
      service.closeAuthenticationSession('authentication-session-1'),
    ).resolves.toBe(1);
    expect(expiredBody.every((value) => value === 0)).toBe(true);
    expect(activeBody.every((value) => value === 0)).toBe(false);
    await expect(
      service.getOwned(active.sessionId, '6:petrov:AA11'),
    ).resolves.toMatchObject({
      authenticationSessionId: 'authentication-session-2',
    });
    expect(accessRequestService.finalizeActiveSession).toHaveBeenCalledWith(
      'expired-correlation',
      'SESSION_CLOSED',
    );
    expect(accessRequestService.finalizeActiveSession).not.toHaveBeenCalledWith(
      'active-correlation',
      expect.anything(),
    );
    await service.onModuleDestroy();
  });

  it('rejects a resource session racing with an expired token-presence lease', async () => {
    let expirationHandler:
      ((session: ExpiredTokenPresenceSession) => Promise<void>) | undefined;
    const trustedDevices = {
      registerTokenPresenceExpirationHandler: jest.fn(
        (handler: (session: ExpiredTokenPresenceSession) => Promise<void>) => {
          expirationHandler = handler;
          return jest.fn();
        },
      ),
    };
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
      formCookieConnectorService as unknown as FormCookieConnectorService,
      trustedDevices as never,
    );
    await expirationHandler?.({
      sessionId: 'expired-authentication-session',
      username: 'petrov',
      userCertificateSerial: 'AA11',
      deviceId: '550e8400-e29b-41d4-a716-446655440000',
    });

    expect(() =>
      service.create(
        '6:petrov:AA11',
        'racing-correlation',
        {
          code: 'reports',
          connectorType: 'static-content',
          sessionTtlSeconds: 300,
        } as Resource,
        {
          kind: 'static-content',
          response: { body: Buffer.from('secret'), contentType: 'text/plain' },
        },
        'expired-authentication-session',
      ),
    ).toThrow('Сессия аппаратного токена завершена');
    await service.onModuleDestroy();
  });

  it('closes every active session for a disabled resource', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
      demoResourceConnectorService as unknown as DemoResourceConnectorService,
    );
    const grafanaCookie = Buffer.from('grafana_session=petrov');
    const demoCookie = Buffer.from('demo_session=ivanov');

    service.create(
      '6:petrov:AA11',
      'grafana-correlation',
      {
        code: 'grafana',
        connectorType: 'grafana_basic_proxy',
        sessionTtlSeconds: 300,
      } as Resource,
      { kind: 'grafana-cookie', cookie: grafanaCookie },
    );
    service.create(
      '6:ivanov:BB22',
      'demo-correlation',
      {
        code: 'test-app',
        connectorType: 'demo_cookie_proxy',
        sessionTtlSeconds: 300,
      } as Resource,
      { kind: 'demo-cookie', cookie: demoCookie },
    );

    await expect(service.closeResourceSessions('grafana')).resolves.toBe(1);
    expect(grafanaCookie.every((value) => value === 0)).toBe(true);
    expect(demoCookie.every((value) => value === 0)).toBe(false);
    expect(accessRequestService.finalizeActiveSession).toHaveBeenCalledWith(
      'grafana-correlation',
      'SESSION_CLOSED',
    );
    expect(accessRequestService.finalizeActiveSession).not.toHaveBeenCalledWith(
      'demo-correlation',
      expect.anything(),
    );
    await service.onModuleDestroy();
  });
});
