import { ForbiddenException } from '@nestjs/common';

import { AuthorizationDenialAuditFilter } from './authorization-denial-audit.filter';

describe('AuthorizationDenialAuditFilter', () => {
  it('records an authenticated forbidden request before returning 403', async () => {
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    const status = jest.fn();
    const json = jest.fn();
    status.mockReturnValue({ json });
    const request = {
      clientIdentity: 'testuser1',
      method: 'GET',
      path: '/admin/users',
      ip: '192.0.2.10',
    };
    const host = {
      switchToHttp: () => ({
        getRequest: () => request,
        getResponse: () => ({ status }),
      }),
    };
    const filter = new AuthorizationDenialAuditFilter(audit as never);

    await filter.catch(new ForbiddenException('Нет полномочий'), host as never);

    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'AUTHORIZATION_DENIED',
        resultCode: 'DENY',
        actorUsername: 'testuser1',
        objectName: 'GET /admin/users',
      }),
    );
    expect(status).toHaveBeenCalledWith(403);
    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({ statusCode: 403 }),
    );
  });

  it('does not invent an actor for an unauthenticated forbidden request', async () => {
    const audit = { record: jest.fn() };
    const status = jest.fn();
    const json = jest.fn();
    status.mockReturnValue({ json });
    const host = {
      switchToHttp: () => ({
        getRequest: () => ({ method: 'GET', path: '/', ip: '192.0.2.10' }),
        getResponse: () => ({ status }),
      }),
    };
    const filter = new AuthorizationDenialAuditFilter(audit as never);

    await filter.catch(new ForbiddenException(), host as never);

    expect(audit.record).not.toHaveBeenCalled();
    expect(status).toHaveBeenCalledWith(403);
  });
});
