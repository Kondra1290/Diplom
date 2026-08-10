import { ExecutionContext, HttpException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

import { AccessRequestRateLimitGuard } from './access-request-rate-limit.guard';

describe('AccessRequestRateLimitGuard', () => {
  function context(serialNumber?: string): ExecutionContext {
    return {
      switchToHttp: () => ({
        getRequest: () => ({
          clientCertificateSerialNumber: serialNumber,
        }),
      }),
    } as unknown as ExecutionContext;
  }

  it('limits repeated access requests per certificate', () => {
    const config = {
      get: jest.fn((name: string) =>
        name === 'ACCESS_REQUEST_RATE_LIMIT' ? '2' : '60000',
      ),
    } as unknown as ConfigService;
    const guard = new AccessRequestRateLimitGuard(config);

    expect(guard.canActivate(context('AA01'))).toBe(true);
    expect(guard.canActivate(context('AA01'))).toBe(true);
    expect(() => guard.canActivate(context('AA01'))).toThrow(HttpException);
    expect(guard.canActivate(context('AA02'))).toBe(true);
  });
});
