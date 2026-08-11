import { Resource } from '../resources/resource.entity';
import { AccessRequestService } from './access-request.service';
import { AccessSessionService } from './access-session.service';

describe('AccessSessionService', () => {
  const accessRequestService = {
    finalizeActiveSession: jest.fn(),
  };

  beforeEach(() => {
    jest.clearAllMocks();
    accessRequestService.finalizeActiveSession.mockResolvedValue(undefined);
  });

  it('stores no password and wipes an upstream cookie when closing', async () => {
    const service = new AccessSessionService(
      accessRequestService as unknown as AccessRequestService,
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
});
