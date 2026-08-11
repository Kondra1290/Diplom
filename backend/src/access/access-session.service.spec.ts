import { Resource } from '../resources/resource.entity';
import { AccessRequestService } from './access-request.service';
import { AccessSessionService } from './access-session.service';
import { DemoResourceConnectorService } from './demo-resource-connector.service';

describe('AccessSessionService', () => {
  const accessRequestService = {
    finalizeActiveSession: jest.fn(),
  };
  const demoResourceConnectorService = {
    closeSession: jest.fn(),
  };

  beforeEach(() => {
    jest.clearAllMocks();
    accessRequestService.finalizeActiveSession.mockResolvedValue(undefined);
    demoResourceConnectorService.closeSession.mockResolvedValue(undefined);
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

    await service.closeOwned(summary.sessionId, 'petrov:serial-a1');

    expect(cookie.every((value) => value === 0)).toBe(true);
    expect(accessRequestService.finalizeActiveSession).toHaveBeenCalledWith(
      'correlation-id',
      'SESSION_CLOSED',
    );
    service.onModuleDestroy();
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
    service.onModuleDestroy();
  });
});
