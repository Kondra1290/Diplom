import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  UnauthorizedException,
} from '@nestjs/common';
import type { Request, Response } from 'express';

import { TRUSTED_DEVICE_SESSION_COOKIE } from './trusted-device-access.service';

const REAUTHENTICATION_REASON = 'trusted-session-expired';

function configuredEntryUrl(request: Request): URL {
  const configured = process.env.TRUSTED_WORKSTATION_ENTRY_URL?.trim();
  if (configured) {
    try {
      const target = new URL(configured);
      if (target.protocol === 'https:' || target.protocol === 'http:') {
        return target;
      }
    } catch {
      // Fall through to the trusted configured origins.
    }
  }

  const origin = (process.env.FRONTEND_ORIGINS ?? '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean)
    .map((value) => {
      try {
        return new URL(value);
      } catch {
        return undefined;
      }
    })
    .find((candidate) => candidate?.hostname === request.hostname);

  if (origin) return origin;

  const hostname = request.hostname || 'localhost';
  const address = hostname.includes(':') ? `[${hostname}]` : hostname;
  return new URL(`${request.protocol || 'https'}://${address}:5173/`);
}

export function trustedWorkstationEntryUrl(request: Request): string {
  const target = configuredEntryUrl(request);
  target.pathname = '/';
  target.search = '';
  target.hash = '';
  target.searchParams.set('reason', REAUTHENTICATION_REASON);
  return target.toString();
}

@Catch(UnauthorizedException)
export class BrowserConsoleAuthenticationFilter implements ExceptionFilter {
  catch(exception: UnauthorizedException, host: ArgumentsHost): void {
    const context = host.switchToHttp();
    const request = context.getRequest<Request>();
    const response = context.getResponse<Response>();
    const acceptsHtml = String(request.headers.accept ?? '').includes(
      'text/html',
    );

    if (
      (request.method === 'GET' || request.method === 'HEAD') &&
      acceptsHtml
    ) {
      response.clearCookie(
        process.env.TRUSTED_DEVICE_SESSION_COOKIE ??
          TRUSTED_DEVICE_SESSION_COOKIE,
        {
          httpOnly: true,
          secure: true,
          sameSite: 'lax',
          path: '/',
        },
      );
      response.setHeader('Cache-Control', 'no-store, max-age=0');
      response.redirect(303, trustedWorkstationEntryUrl(request));
      return;
    }

    const status = exception.getStatus();
    const body = exception.getResponse();
    response.status(status).json(
      typeof body === 'string'
        ? {
            message: body,
            error: 'Unauthorized',
            statusCode: status,
          }
        : body,
    );
  }
}
