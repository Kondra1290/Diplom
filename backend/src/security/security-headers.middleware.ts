import { NextFunction, Request, Response } from 'express';

export function browserOriginProtectionMiddleware(
  allowedOrigins: ReadonlySet<string>,
  originIndependentPostPaths: ReadonlySet<string> = new Set(),
) {
  return (request: Request, response: Response, next: NextFunction): void => {
    if (
      request.method === 'POST' &&
      originIndependentPostPaths.has(request.path)
    ) {
      next();
      return;
    }

    const origin = request.get('origin');

    if (
      origin &&
      !allowedOrigins.has(origin) &&
      !isHttpsSameOrigin(request, origin)
    ) {
      response.status(403).json({
        statusCode: 403,
        message: 'Browser origin is not allowed',
        error: 'Forbidden',
      });
      return;
    }

    next();
  };
}

function isHttpsSameOrigin(request: Request, origin: string): boolean {
  try {
    const parsed = new URL(origin);
    return parsed.protocol === 'https:' && parsed.host === request.get('host');
  } catch {
    return false;
  }
}

export function securityHeadersMiddleware(
  _request: Request,
  response: Response,
  next: NextFunction,
): void {
  response.setHeader(
    'Cache-Control',
    'no-store, no-cache, must-revalidate, private',
  );
  response.setHeader('Pragma', 'no-cache');
  response.setHeader('Expires', '0');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('X-Frame-Options', 'DENY');
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
  );
  response.setHeader('Strict-Transport-Security', 'max-age=31536000');
  response.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=()',
  );

  next();
}
