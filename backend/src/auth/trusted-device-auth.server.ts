import {
  constants as cryptoConstants,
  createHash,
  randomBytes,
} from 'node:crypto';
import { createServer, type Server } from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { PeerCertificate, TLSSocket } from 'node:tls';

import { Logger } from '@nestjs/common';

import { normalizeCertificateSerialNumber } from './certificate-serial';
import { TrustedDeviceAccessService } from './trusted-device-access.service';
import { TLS12_AEAD_SERVER_OPTIONS } from '../security/tls-policy';

export interface TrustedDeviceAuthServerOptions {
  port: number;
  host?: string;
  key: Buffer;
  cert: Buffer;
  ca: Buffer;
  userLoginUrl: string;
  browserLoginUrl?: string;
  createUserLoginUrl?: (baseLoginUrl: URL) => Promise<URL>;
  listAllowedUserCertificateSerials?: () => Promise<string[]>;
}

export function extractTrustedDeviceId(
  certificate: Pick<PeerCertificate, 'subjectaltname'>,
): string | undefined {
  const value = certificate.subjectaltname
    ?.split(',')
    .map((part) => part.trim())
    .find((part) => part.startsWith('URI:urn:pam:device:'))
    ?.slice('URI:urn:pam:device:'.length)
    .trim();
  return value &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      value,
    )
    ? value.toLowerCase()
    : undefined;
}

export function startTrustedDeviceAuthServer(
  service: TrustedDeviceAccessService,
  options: TrustedDeviceAuthServerOptions,
): Server {
  const logger = new Logger('TrustedDeviceAuth');
  const server = createServer(
    {
      key: options.key,
      cert: options.cert,
      ca: options.ca,
      requestCert: true,
      rejectUnauthorized: true,
      ...TLS12_AEAD_SERVER_OPTIONS,
      maxVersion: 'TLSv1.2',
      // Windows TPM keys enrolled with KeySpec=1 and legacy smart-card CSPs
      // can sign RSA PKCS#1 but may stall when Schannel selects RSA-PSS.
      sigalgs: 'rsa_pkcs1_sha256',
      secureOptions: cryptoConstants.SSL_OP_NO_TICKET,
      sessionTimeout: 1,
      handshakeTimeout: 30_000,
    },
    (request, response) => {
      void handleRequest(service, options, request, response);
    },
  );

  server.on('tlsClientError', (error, socket) => {
    logger.warn(
      `Device mTLS handshake failed from ${socket.remoteAddress ?? 'unknown'}: ${error.message}`,
    );
  });
  server.on('clientError', (error, socket) => {
    logger.warn(`Device mTLS client error: ${error.message}`);
    socket.destroy();
  });
  server.requestTimeout = 10_000;
  server.headersTimeout = 5_000;
  server.listen(options.port, options.host, () => {
    logger.log(
      `Device mTLS contour is listening on ${options.host ?? '0.0.0.0'}:${options.port}`,
    );
  });
  return server;
}

async function handleRequest(
  service: TrustedDeviceAccessService,
  options: TrustedDeviceAuthServerOptions,
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  response.setHeader('Cache-Control', 'no-store, max-age=0');
  response.setHeader('Pragma', 'no-cache');
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader('Strict-Transport-Security', 'max-age=31536000');
  response.setHeader('Content-Security-Policy', "default-src 'none'");
  response.setHeader('X-Frame-Options', 'DENY');
  response.setHeader('X-Content-Type-Options', 'nosniff');

  try {
    const url = new URL(request.url ?? '/', 'https://device-auth.invalid');
    if (request.method !== 'GET' || url.pathname !== '/device-auth/start') {
      writeError(
        response,
        404,
        'Маршрут контура доверенного устройства не найден',
      );
      return;
    }

    const socket = request.socket as TLSSocket;
    if (!socket.authorized) {
      writeError(
        response,
        401,
        'Сертификат рабочего места не прошёл TLS-проверку',
      );
      return;
    }
    const certificate = socket.getPeerCertificate();
    const deviceId = extractTrustedDeviceId(certificate);
    const serial = normalizeCertificateSerialNumber(
      certificate.serialNumber ?? '',
    );
    const certificateFingerprint = certificate.raw?.length
      ? createHash('sha256').update(certificate.raw).digest('base64url')
      : '';
    if (!deviceId || !serial || !certificateFingerprint) {
      writeError(
        response,
        401,
        'Сертификат не содержит идентификатор или серийный номер доверенного устройства',
      );
      return;
    }

    const issued = await service.issueGrant(
      deviceId,
      serial,
      certificateFingerprint,
      request.socket.remoteAddress,
    );
    const baseLoginUrl = resolveUserLoginUrl(
      options.userLoginUrl,
      request.headers.host,
      request.socket.remoteAddress,
    );
    const redirect = options.createUserLoginUrl
      ? await options.createUserLoginUrl(baseLoginUrl)
      : baseLoginUrl;
    const browserLoginUrl = options.browserLoginUrl
      ? resolveUserLoginUrl(
          options.browserLoginUrl,
          request.headers.host,
          request.socket.remoteAddress,
        )
      : undefined;
    const allowedUserCertificateSerials =
      await options.listAllowedUserCertificateSerials?.();
    if (request.headers.accept?.includes('application/json')) {
      response.statusCode = 200;
      response.setHeader('Content-Type', 'application/json; charset=utf-8');
      response.end(
        JSON.stringify({
          loginUrl: redirect.toString(),
          browserLoginUrl: browserLoginUrl?.toString(),
          grant: issued.grant,
          expiresAt: issued.expiresAt.toISOString(),
          allowedUserCertificateSerials,
        }),
      );
      return;
    }

    response.statusCode = 200;
    response.setHeader('Content-Type', 'text/html; charset=utf-8');
    const nonce = randomBytes(18).toString('base64');
    response.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; script-src 'nonce-${nonce}'; form-action ${redirect.origin}; base-uri 'none'; frame-ancestors 'none'`,
    );
    response.end(renderGrantSubmissionPage(redirect, issued.grant, nonce));
  } catch (error: unknown) {
    writeError(
      response,
      typeof error === 'object' && error && 'status' in error
        ? Number(error.status) || 500
        : 500,
      error instanceof Error
        ? error.message
        : 'Не удалось подтвердить доверенное рабочее место',
    );
  }
}

export function resolveUserLoginUrl(
  configuredUrl: string,
  requestHost?: string,
  remoteAddress?: string,
): URL {
  const redirect = new URL(configuredUrl);
  const normalizedRemoteAddress = remoteAddress?.replace(/^::ffff:/i, '');
  if (!['127.0.0.1', '::1'].includes(normalizedRemoteAddress ?? '')) {
    return redirect;
  }

  try {
    const requested = new URL(`https://${requestHost ?? ''}`);
    if (
      ['localhost', '127.0.0.1', '::1', '[::1]'].includes(requested.hostname)
    ) {
      redirect.hostname = requested.hostname;
    }
  } catch {
    // Keep the configured, administrator-controlled redirect.
  }
  return redirect;
}

export function renderGrantSubmissionPage(
  loginUrl: URL,
  grant: string,
  scriptNonce: string,
): string {
  return `<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Проверка доверенного рабочего места</title></head><body><p>Рабочее место подтверждено. Выполняется проверка сертификата пользователя…</p><form id="device-login" method="post" action="${escapeHtml(loginUrl.toString())}"><input type="hidden" name="grant" value="${escapeHtml(grant)}"><noscript><button type="submit">Продолжить</button></noscript></form><script nonce="${escapeHtml(scriptNonce)}">document.getElementById('device-login').submit();</script></body></html>`;
}

function writeError(
  response: ServerResponse,
  statusCode: number,
  message: string,
): void {
  response.statusCode = statusCode;
  response.setHeader('Content-Type', 'text/html; charset=utf-8');
  response.end(
    `<!doctype html><html lang="ru"><meta charset="utf-8"><title>Доверенное рабочее место</title><body><h1>Проверка устройства не выполнена</h1><p>${escapeHtml(message)}</p></body></html>`,
  );
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => {
    const entities: Record<string, string> = {
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    };
    return entities[character];
  });
}
