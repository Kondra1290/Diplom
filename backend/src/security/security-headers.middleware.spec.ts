import { NextFunction, Request, Response } from 'express';

import {
  browserOriginProtectionMiddleware,
  securityHeadersMiddleware,
} from './security-headers.middleware';

describe('securityHeadersMiddleware', () => {
  it('prevents caching and adds defensive response headers', () => {
    const setHeader = jest.fn();
    const response = {
      setHeader,
    } as unknown as Response;
    const next = jest.fn() as NextFunction;

    securityHeadersMiddleware({} as Request, response, next);

    expect(setHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store, no-cache, must-revalidate, private',
    );
    expect(setHeader).toHaveBeenCalledWith('X-Content-Type-Options', 'nosniff');
    expect(setHeader).toHaveBeenCalledWith('X-Frame-Options', 'DENY');
    expect(setHeader).toHaveBeenCalledWith(
      'Content-Security-Policy',
      "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    );
    expect(setHeader).toHaveBeenCalledWith(
      'Strict-Transport-Security',
      'max-age=31536000',
    );
    expect(next).toHaveBeenCalledTimes(1);
  });
});

describe('browserOriginProtectionMiddleware', () => {
  const allowedOrigins = new Set(['https://localhost:5173']);

  it('allows a configured browser origin', () => {
    const middleware = browserOriginProtectionMiddleware(allowedOrigins);
    const request = {
      get: jest.fn().mockReturnValue('https://localhost:5173'),
    } as unknown as Request;
    const next = jest.fn() as NextFunction;

    middleware(request, {} as Response, next);

    expect(next).toHaveBeenCalledTimes(1);
  });

  it('rejects an untrusted browser origin', () => {
    const middleware = browserOriginProtectionMiddleware(allowedOrigins);
    const request = {
      get: jest.fn().mockReturnValue('https://attacker.example'),
    } as unknown as Request;
    const json = jest.fn();
    const status = jest.fn().mockReturnValue({ json });

    middleware(request, { status } as unknown as Response, jest.fn());

    expect(status).toHaveBeenCalledWith(403);
    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({ statusCode: 403 }),
    );
  });

  it('allows non-browser clients without an Origin header', () => {
    const middleware = browserOriginProtectionMiddleware(allowedOrigins);
    const request = {
      get: jest.fn().mockReturnValue(undefined),
    } as unknown as Request;
    const next = jest.fn() as NextFunction;

    middleware(request, {} as Response, next);

    expect(next).toHaveBeenCalledTimes(1);
  });
});
