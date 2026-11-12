import { constants as cryptoConstants } from 'node:crypto';
import type { RequestListener } from 'node:http';
import { createServer, type Server } from 'node:https';

import { Logger } from '@nestjs/common';

export const TRUSTED_USER_PORTAL_SIGNATURE_ALGORITHMS =
  'rsa_pkcs1_sha256:rsa_pkcs1_sha1';
export const TRUSTED_USER_PORTAL_CIPHERS =
  'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-GCM-SHA256:@SECLEVEL=0';

export interface TrustedUserPortalManagerOptions {
  host?: string;
  key: Buffer;
  cert: Buffer;
  ca: Buffer;
  requestListener: RequestListener;
  lifetimeMs: number;
  onServer?: (server: Server) => void;
}

export function userPortalUrl(baseUrl: URL, port: number): URL {
  const result = new URL(baseUrl);
  result.port = String(port);
  return result;
}

export class TrustedUserPortalManager {
  private readonly logger = new Logger(TrustedUserPortalManager.name);
  private readonly servers = new Set<Server>();

  constructor(private readonly options: TrustedUserPortalManagerOptions) {}

  async open(baseLoginUrl: URL): Promise<URL> {
    const server = createServer(
      {
        key: this.options.key,
        cert: this.options.cert,
        ca: this.options.ca,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        maxVersion: 'TLSv1.2',
        // Legacy Aktiv ruToken CSP containers with KeySpec=Exchange can sign
        // SHA-256 data through CryptoAPI but Schannel exposes only the TLS 1.2
        // rsa_pkcs1_sha1 client-auth scheme. This compatibility is isolated
        // to the short-lived per-login user contour; the device contour and
        // the browser portal retain their stronger defaults.
        sigalgs: TRUSTED_USER_PORTAL_SIGNATURE_ALGORITHMS,
        ciphers: TRUSTED_USER_PORTAL_CIPHERS,
        secureOptions: cryptoConstants.SSL_OP_NO_TICKET,
        sessionTimeout: 1,
        handshakeTimeout: 30_000,
      },
      this.options.requestListener,
    );
    server.requestTimeout = 30_000;
    server.headersTimeout = 10_000;
    server.on('tlsClientError', (error, socket) => {
      this.logger.warn(
        `User mTLS handshake failed from ${socket.remoteAddress ?? 'unknown'}: ${error.message}`,
      );
    });

    await new Promise<void>((resolve, reject) => {
      const onError = (error: Error) => {
        server.off('listening', onListening);
        reject(error);
      };
      const onListening = () => {
        server.off('error', onError);
        resolve();
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen({
        port: 0,
        host: this.options.host,
        // A localhost URL is commonly resolved to ::1 first. Keep the
        // temporary per-login contour reachable over IPv4 as well so a
        // browser never waits for an IPv6 connection to time out.
        ipv6Only: false,
      });
    });

    const address = server.address();
    if (!address || typeof address === 'string') {
      server.close();
      throw new Error('Не удалось определить порт временного mTLS-контура');
    }

    this.servers.add(server);
    server.once('close', () => this.servers.delete(server));
    this.options.onServer?.(server);
    const timer = setTimeout(
      () => this.closeServer(server),
      this.options.lifetimeMs,
    );
    timer.unref();

    return userPortalUrl(baseLoginUrl, address.port);
  }

  async closeAll(): Promise<void> {
    const servers = [...this.servers];
    await Promise.all(
      servers.map(
        (server) =>
          new Promise<void>((resolve) => {
            if (!server.listening) {
              resolve();
              return;
            }
            server.close(() => resolve());
            server.closeAllConnections();
          }),
      ),
    );
    this.servers.clear();
  }

  private closeServer(server: Server): void {
    if (!server.listening) return;
    server.close();
    server.closeAllConnections();
  }
}
