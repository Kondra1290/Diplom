import { NextFunction, Request, Response } from 'express';
import { TLSSocket } from 'node:tls';

import { extractClientCertificateIdentity } from './certificate-identity';

const ADMINISTRATOR_PATHS = [
  '/admin',
  '/audit',
  '/ldap/admin-console',
  '/ldap/admin-login',
  '/ldap/admin-presence',
  '/ldap/login',
  '/ldap/me',
];

export function requiresAdministratorConnectionIsolation(
  path: string,
  identity: string | undefined,
  administratorUsername = process.env.ADMIN_HARDWARE_USERNAME?.trim() ||
    'admin1',
): boolean {
  if (path === '/ldap/token-presence') return true;

  return (
    identity === administratorUsername &&
    ADMINISTRATOR_PATHS.some(
      (prefix) => path === prefix || path.startsWith(`${prefix}/`),
    )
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
    identity = extractClientCertificateIdentity(socket.getPeerCertificate());
  }

  if (requiresAdministratorConnectionIsolation(request.path, identity)) {
    // The next administrator request must establish a new full TLS session,
    // so removing the hardware token makes subsequent operations fail closed.
    response.setHeader('Connection', 'close');
    response.shouldKeepAlive = false;
  }

  next();
}
