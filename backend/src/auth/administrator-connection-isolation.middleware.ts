import { NextFunction, Request, Response } from 'express';
import { TLSSocket } from 'node:tls';

// Only these boundary requests need to close the TLS connection. Closing every
// /admin request forces a hardware token to perform a fresh signature for each
// item loaded by the console and can stall CSP-backed tokens during bootstrap.
// The presence endpoint is polled separately; closing its response makes the
// following poll perform a new handshake and fail once the token is removed.
const ADMINISTRATOR_HANDSHAKE_PATHS = new Set([
  '/ldap/admin-console',
  '/ldap/admin-login',
  '/ldap/admin-presence',
  '/ldap/login',
]);

export function requiresAdministratorConnectionIsolation(
  path: string,
  identity: string | undefined,
  administratorUsername = process.env.ADMIN_HARDWARE_USERNAME?.trim() ||
    'admin1',
): boolean {
  return (
    identity === administratorUsername &&
    ADMINISTRATOR_HANDSHAKE_PATHS.has(path)
  );
}

export function administratorConnectionIsolationMiddleware(
  request: Request,
  response: Response,
  next: NextFunction,
): void {
  const socket = request.socket;
  let identity: string | undefined;

  if (socket instanceof TLSSocket && socket.authorized) {
    const commonName = socket.getPeerCertificate().subject?.CN;
    identity = (Array.isArray(commonName) ? commonName[0] : commonName)?.trim();
  }

  if (requiresAdministratorConnectionIsolation(request.path, identity)) {
    // The next administrator request must establish a new full TLS session,
    // so removing the hardware token makes subsequent operations fail closed.
    response.setHeader('Connection', 'close');
    response.shouldKeepAlive = false;
  }

  next();
}
