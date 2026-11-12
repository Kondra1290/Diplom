import { NextFunction, Request, Response } from 'express';

import {
  CSRF_COOKIE_NAME,
  createCsrfToken,
  csrfProtectionMiddleware,
  readCsrfCookie,
} from './csrf-protection';
import { CsrfController } from './csrf.controller';

describe('csrfProtectionMiddleware', () => {
  it('accepts a matching cookie and request header for a browser mutation', () => {
    const token = createCsrfToken();
    const middleware = csrfProtectionMiddleware();
    const request = {
      method: 'POST',
      path: '/admin/resources',
      headers: { cookie: `${CSRF_COOKIE_NAME}=${token}` },
      get: jest.fn((name: string) => {
        if (name === 'origin') return 'https://diplom.demo.test:5173';
        if (name === 'x-csrf-token') return token;
        return undefined;
      }),
    } as unknown as Request;
    const next = jest.fn() as NextFunction;

    middleware(request, {} as Response, next);

    expect(next).toHaveBeenCalledTimes(1);
  });

  it('rejects a browser mutation without a token', () => {
    const middleware = csrfProtectionMiddleware();
    const request = {
      method: 'DELETE',
      path: '/admin/resources/example',
      headers: {},
      get: jest.fn((name: string) =>
        name === 'origin' ? 'https://diplom.demo.test:5173' : undefined,
      ),
    } as unknown as Request;
    const json = jest.fn();
    const status = jest.fn().mockReturnValue({ json });
    const setHeader = jest.fn();

    middleware(
      request,
      { status, setHeader } as unknown as Response,
      jest.fn(),
    );

    expect(status).toHaveBeenCalledWith(403);
    expect(setHeader).toHaveBeenCalledWith('X-CSRF-Error', 'invalid-token');
    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({ code: 'CSRF_TOKEN_INVALID' }),
    );
  });

  it('allows non-browser API clients without a CSRF token', () => {
    const middleware = csrfProtectionMiddleware();
    const request = {
      method: 'POST',
      path: '/access/request',
      headers: {},
      get: jest.fn().mockReturnValue(undefined),
    } as unknown as Request;
    const next = jest.fn() as NextFunction;

    middleware(request, {} as Response, next);

    expect(next).toHaveBeenCalledTimes(1);
  });

  it('preserves one-time login and target proxy protocols', () => {
    const middleware = csrfProtectionMiddleware(
      new Set(['/ldap/device-login']),
      ['/grafana'],
    );
    const next = jest.fn() as NextFunction;
    const request = {
      method: 'POST',
      path: '/grafana/api/query',
      headers: {},
      get: jest.fn().mockReturnValue('https://diplom.demo.test:3000'),
    } as unknown as Request;

    middleware(request, {} as Response, next);

    expect(next).toHaveBeenCalledTimes(1);
  });
});

describe('readCsrfCookie', () => {
  it('reads only a correctly formatted host CSRF cookie', () => {
    const token = createCsrfToken();
    expect(readCsrfCookie(`other=value; ${CSRF_COOKIE_NAME}=${token}`)).toBe(
      token,
    );
    expect(readCsrfCookie(`${CSRF_COOKIE_NAME}=invalid`)).toBeUndefined();
  });
});

describe('CsrfController', () => {
  it('issues the token in a secure host-only cookie', () => {
    const cookie = jest.fn();
    const setHeader = jest.fn();
    const response = { cookie, setHeader } as unknown as Response;

    const result = new CsrfController().issueToken(
      { headers: {} } as Request,
      response,
    );

    expect(result.csrfToken).toHaveLength(43);
    expect(cookie).toHaveBeenCalledWith(
      CSRF_COOKIE_NAME,
      result.csrfToken,
      expect.objectContaining({
        httpOnly: true,
        secure: true,
        sameSite: 'strict',
        path: '/',
      }),
    );
  });
});
