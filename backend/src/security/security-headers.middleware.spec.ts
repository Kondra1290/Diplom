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

  it('allows the same HTTPS origin on a temporary user mTLS port', () => {
    const middleware = browserOriginProtectionMiddleware(allowedOrigins);
    const request = {
      get: jest.fn((name: string) =>
        name === 'origin' ? 'https://localhost:49152' : 'localhost:49152',
      ),
    } as unknown as Request;
    const next = jest.fn() as NextFunction;

    middleware(request, {} as Response, next);

    expect(next).toHaveBeenCalledTimes(1);
  });

  it('does not treat an HTTP origin as a temporary user portal', () => {
    const middleware = browserOriginProtectionMiddleware(allowedOrigins);
    const request = {
      get: jest.fn((name: string) =>
        name === 'origin' ? 'http://localhost:49152' : 'localhost:49152',
      ),
    } as unknown as Request;
    const json = jest.fn();
    const status = jest.fn().mockReturnValue({ json });

    middleware(request, { status } as unknown as Response, jest.fn());

    expect(status).toHaveBeenCalledWith(403);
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

  it('does not depend on browser Origin for the one-time device login POST', () => {
    const middleware = browserOriginProtectionMiddleware(
      allowedOrigins,
      new Set(['/ldap/device-login']),
    );
    const get = jest.fn().mockReturnValue('null');
    const request = {
      method: 'POST',
      path: '/ldap/device-login',
      get,
    } as unknown as Request;
    const next = jest.fn() as NextFunction;

    middleware(request, {} as Response, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(get).not.toHaveBeenCalled();
  });

  it('keeps Origin protection on non-POST requests to the login path', () => {
    const middleware = browserOriginProtectionMiddleware(
      allowedOrigins,
      new Set(['/ldap/device-login']),
    );
    const request = {
      method: 'GET',
      path: '/ldap/device-login',
      get: jest.fn().mockReturnValue('https://attacker.example'),
    } as unknown as Request;
    const json = jest.fn();
    const status = jest.fn().mockReturnValue({ json });

    middleware(request, { status } as unknown as Response, jest.fn());

    expect(status).toHaveBeenCalledWith(403);
  });
});
