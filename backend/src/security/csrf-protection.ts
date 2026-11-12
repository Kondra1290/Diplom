import { randomBytes, timingSafeEqual } from 'node:crypto';

import { NextFunction, Request, Response } from 'express';

export const CSRF_COOKIE_NAME = '__Host-pam_csrf';
export const CSRF_HEADER_NAME = 'x-csrf-token';
export const CSRF_TOKEN_PATH = '/csrf-token';

const CSRF_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function createCsrfToken(): string {
  return randomBytes(32).toString('base64url');
}

export function readCsrfCookie(cookieHeader?: string): string | undefined {
  if (!cookieHeader) return undefined;

  for (const part of cookieHeader.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;
    const name = part.slice(0, separator).trim();
    if (name !== CSRF_COOKIE_NAME) continue;

    const value = part.slice(separator + 1).trim();
    return CSRF_TOKEN_PATTERN.test(value) ? value : undefined;
  }

  return undefined;
}

export function isValidCsrfToken(value: string | undefined): value is string {
  return Boolean(value && CSRF_TOKEN_PATTERN.test(value));
}

export function csrfProtectionMiddleware(
  exemptPaths: ReadonlySet<string> = new Set(),
  exemptPrefixes: readonly string[] = [],
) {
  return (request: Request, response: Response, next: NextFunction): void => {
    const method = request.method.toUpperCase();
    if (
      SAFE_METHODS.has(method) ||
      exemptPaths.has(request.path) ||
      exemptPrefixes.some(
        (prefix) =>
          request.path === prefix || request.path.startsWith(`${prefix}/`),
      ) ||
      !isBrowserRequest(request)
    ) {
      next();
      return;
    }

    const cookieToken = readCsrfCookie(request.headers.cookie);
    const headerToken = request.get(CSRF_HEADER_NAME);
    if (!tokensMatch(cookieToken, headerToken)) {
      response.setHeader('X-CSRF-Error', 'invalid-token');
      response.status(403).json({
        statusCode: 403,
        code: 'CSRF_TOKEN_INVALID',
        message: 'CSRF-токен отсутствует или не прошёл проверку',
        error: 'Forbidden',
      });
      return;
    }

    next();
  };
}

function isBrowserRequest(request: Request): boolean {
  if (request.get('origin') || request.get('sec-fetch-site')) return true;
  if (readCookie(request.headers.cookie, 'pam_device_session')) return true;
  return /Mozilla\//i.test(request.get('user-agent') ?? '');
}

function readCookie(cookieHeader: string | undefined, name: string): string {
  if (!cookieHeader) return '';
  for (const part of cookieHeader.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      return part.slice(separator + 1).trim();
    }
  }
  return '';
}

function tokensMatch(
  cookieToken: string | undefined,
  headerToken: string | undefined,
): boolean {
  if (!isValidCsrfToken(cookieToken) || !isValidCsrfToken(headerToken)) {
    return false;
  }

  const cookieBuffer = Buffer.from(cookieToken, 'utf8');
  const headerBuffer = Buffer.from(headerToken, 'utf8');
  return (
    cookieBuffer.length === headerBuffer.length &&
    timingSafeEqual(cookieBuffer, headerBuffer)
  );
}
