import { UnauthorizedException } from '@nestjs/common';
import type { ArgumentsHost } from '@nestjs/common';
import type { Request, Response } from 'express';

import { BrowserConsoleAuthenticationFilter } from './browser-console-authentication.filter';

function createHost(
  request: Partial<Request>,
  response: Partial<Response>,
): ArgumentsHost {
  return {
    switchToHttp: () => ({
      getRequest: () => request,
      getResponse: () => response,
      getNext: () => undefined,
    }),
  } as ArgumentsHost;
}

describe('BrowserConsoleAuthenticationFilter', () => {
  const previousEntryUrl = process.env.TRUSTED_WORKSTATION_ENTRY_URL;

  afterEach(() => {
    if (previousEntryUrl === undefined) {
      delete process.env.TRUSTED_WORKSTATION_ENTRY_URL;
    } else {
      process.env.TRUSTED_WORKSTATION_ENTRY_URL = previousEntryUrl;
    }
  });

  it('redirects an HTML console request to the trusted workstation entry', () => {
    process.env.TRUSTED_WORKSTATION_ENTRY_URL = 'https://diplom.demo.test:5173/';
    const response = {
      clearCookie: jest.fn(),
      setHeader: jest.fn(),
      redirect: jest.fn(),
    };
    const host = createHost(
      {
        method: 'GET',
        protocol: 'https',
        hostname: 'diplom.demo.test',
        headers: { accept: 'text/html,application/xhtml+xml' },
      },
      response,
    );

    new BrowserConsoleAuthenticationFilter().catch(
      new UnauthorizedException(
        'Требуется действительная сессия доверенного рабочего места',
      ),
      host,
    );

    expect(response.clearCookie).toHaveBeenCalledWith(
      'pam_device_session',
      expect.objectContaining({ path: '/' }),
    );
    expect(response.redirect).toHaveBeenCalledWith(
      303,
      'https://diplom.demo.test:5173/?reason=trusted-session-expired',
    );
  });

  it('preserves the JSON 401 response for an API client', () => {
    const json = jest.fn();
    const status = jest.fn(() => ({ json }));
    const response = { status };
    const host = createHost(
      {
        method: 'GET',
        protocol: 'https',
        hostname: 'diplom.demo.test',
        headers: { accept: 'application/json' },
      },
      response,
    );

    new BrowserConsoleAuthenticationFilter().catch(
      new UnauthorizedException('Сессия недействительна'),
      host,
    );

    expect(status).toHaveBeenCalledWith(401);
    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({
        message: 'Сессия недействительна',
        statusCode: 401,
      }),
    );
  });
});
