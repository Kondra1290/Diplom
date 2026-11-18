import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { constants as cryptoConstants } from 'node:crypto';
import { TLSSocket } from 'node:tls';

import { Logger, ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';

import { AppModule } from './app.module';
import { EnrollmentAgentLifecycleService } from './admin/enrollment-agent-lifecycle.service';
import { administratorConnectionIsolationMiddleware } from './auth/administrator-connection-isolation.middleware';
import { SshTerminalGatewayService } from './access/ssh-terminal-gateway.service';
import { TrustedDeviceAuthLifecycleService } from './auth/trusted-device-auth-lifecycle.service';
import {
  browserOriginProtectionMiddleware,
  securityHeadersMiddleware,
} from './security/security-headers.middleware';
import { csrfProtectionMiddleware } from './security/csrf-protection';
import { TLS12_AEAD_SERVER_OPTIONS } from './security/tls-policy';

function loadLocalEnvironment(): void {
  if (existsSync('.env')) {
    process.loadEnvFile('.env');
  }
}

function createHttpsOptions():
  | {
      key: Buffer;
      cert: Buffer;
      ca: Buffer;
      requestCert: true;
      rejectUnauthorized: true;
      minVersion: 'TLSv1.2';
      maxVersion: 'TLSv1.2';
      sigalgs: string;
      ciphers: string;
      honorCipherOrder: true;
      secureOptions: number;
      sessionTimeout: number;
    }
  | undefined {
  const keyPath = process.env.HTTPS_KEY_PATH;
  const certPath = process.env.HTTPS_CERT_PATH;
  const caPath = process.env.HTTPS_CA_PATH;
  const configuredPaths = [keyPath, certPath, caPath].filter(Boolean);

  if (configuredPaths.length === 0) {
    return undefined;
  }

  if (!keyPath || !certPath || !caPath) {
    throw new Error(
      'HTTPS_KEY_PATH, HTTPS_CERT_PATH and HTTPS_CA_PATH must be configured together',
    );
  }

  return {
    key: readFileSync(keyPath),
    cert: readFileSync(certPath),
    ca: readFileSync(caPath),
    requestCert: true,
    rejectUnauthorized: true,
    ...TLS12_AEAD_SERVER_OPTIONS,
    // Aktiv ruToken CSP v1.0 exposes a legacy CryptoAPI RSA key. TLS 1.3
    // requires RSA-PSS for CertificateVerify, while this provider supports
    // the TLS 1.2 RSA PKCS#1 client-certificate flow used by Windows/Chrome.
    maxVersion: 'TLSv1.2',
    sigalgs: 'rsa_pkcs1_sha256',
    secureOptions: cryptoConstants.SSL_OP_NO_TICKET,
    sessionTimeout: 1,
  };
}

async function bootstrap(): Promise<void> {
  loadLocalEnvironment();

  const httpsOptions = createHttpsOptions();
  const port = Number(process.env.PORT ?? 3000);
  const frontendOrigins = (
    process.env.FRONTEND_ORIGINS ??
    'https://localhost:5173,https://127.0.0.1:5173'
  )
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);
  const backendOrigins = (
    process.env.BACKEND_ORIGINS ??
    `https://localhost:${port},https://127.0.0.1:${port}`
  )
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);
  if (!httpsOptions && process.env.NODE_ENV === 'production') {
    throw new Error('mTLS is required in production');
  }

  if (!httpsOptions) {
    Logger.warn(
      'mTLS is not configured; certificate-protected routes are unavailable',
      'Bootstrap',
    );
  }

  const app = await NestFactory.create<NestExpressApplication>(AppModule, {
    httpsOptions,
  });

  app.enableShutdownHooks();
  app.disable('x-powered-by');
  // Keep API values intact for JSON clients while escaping raw HTML-significant
  // characters so untrusted text is never emitted as literal markup.
  app.set('json escape', true);
  app.use(
    browserOriginProtectionMiddleware(
      new Set([...frontendOrigins, ...backendOrigins]),
      // This mTLS hand-off is authenticated by the user certificate and a
      // short-lived, single-use device grant. Browser-generated Origin values
      // are deliberately not part of that authentication protocol.
      new Set(['/ldap/device-login', '/ldap/session-login']),
    ),
  );
  app.use(
    csrfProtectionMiddleware(
      new Set(['/ldap/device-login', '/ldap/session-login']),
      // These paths proxy independently protected target applications whose
      // HTML cannot be modified to add the PAM control-plane CSRF header.
      ['/grafana', '/demo', '/connector'],
    ),
  );
  app.use(securityHeadersMiddleware);
  app.use(administratorConnectionIsolationMiddleware);

  const frontendDistPath = resolve(
    process.env.FRONTEND_DIST_PATH ?? '../frontend/dist',
  );
  if (existsSync(frontendDistPath)) {
    app.useStaticAssets(frontendDistPath, {
      index: false,
    });
  }

  app.enableCors({
    origin: frontendOrigins,
    credentials: true,
    exposedHeaders: [
      'Content-Disposition',
      'X-Package-SHA256',
      'X-Installer-Platform',
      'X-CSRF-Error',
    ],
  });

  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
    }),
  );

  const server = await app.listen(port);
  app.get(SshTerminalGatewayService).attach(server);
  server.on('tlsClientError', (error: Error, socket: TLSSocket) => {
    Logger.warn(
      `TLS client handshake failed from ${socket.remoteAddress ?? 'unknown'}: ${error.message}`,
      'Bootstrap',
    );
  });
  server.on(
    'resumeSession',
    (
      _sessionId: Buffer,
      callback: (error: Error | null, sessionData: Buffer | null) => void,
    ) => callback(null, null),
  );

  const enrollmentAgentPort = Number(process.env.ENROLLMENT_AGENT_PORT ?? '0');
  if (enrollmentAgentPort > 0) {
    if (!httpsOptions) {
      throw new Error(
        'Для интерфейса службы регистрации аппаратных токенов требуется настройка HTTPS',
      );
    }
    app.get(EnrollmentAgentLifecycleService).start({
      port: enrollmentAgentPort,
      host: process.env.ENROLLMENT_AGENT_HOST?.trim() || undefined,
      key: httpsOptions.key,
      cert: httpsOptions.cert,
    });
  }

  const deviceMtlsPort = Number(process.env.DEVICE_MTLS_PORT ?? '0');
  if (deviceMtlsPort > 0) {
    if (!httpsOptions) {
      throw new Error(
        'Для отдельного mTLS-контура доверенных устройств требуется настройка HTTPS',
      );
    }
    const deviceCaPath = process.env.DEVICE_MTLS_CA_PATH?.trim();
    const deviceCa = deviceCaPath
      ? readFileSync(deviceCaPath)
      : httpsOptions.ca;
    const configuredUserLoginUrl =
      process.env.DEVICE_MTLS_USER_LOGIN_URL?.trim() ||
      `https://127.0.0.1:${port}/ldap/device-login`;
    const browserPortalPort = Number(
      process.env.TRUSTED_BROWSER_PORTAL_PORT ?? '3001',
    );
    const browserLoginUrl = new URL(configuredUserLoginUrl);
    browserLoginUrl.port = String(browserPortalPort);
    browserLoginUrl.pathname = '/ldap/session-login';
    browserLoginUrl.search = '';
    app.get(TrustedDeviceAuthLifecycleService).start({
      port: deviceMtlsPort,
      host: process.env.DEVICE_MTLS_HOST?.trim() || undefined,
      key: httpsOptions.key,
      cert: httpsOptions.cert,
      ca: deviceCa,
      // The permanent device contour trusts only the workstation CA, while
      // the short-lived user contour must also accept the isolated Testing CA
      // used by ZAP/Postman security tests. Application-level serial and SAN
      // checks still restrict the accepted user certificates.
      userPortalCa: httpsOptions.ca,
      userLoginUrl: configuredUserLoginUrl,
      browserLoginUrl: browserLoginUrl.toString(),
      userPortalRequestListener: app.getHttpAdapter().getInstance(),
      // The device contour can be intentionally IPv4-only, but browser
      // navigation to localhost may prefer ::1. User portals therefore use
      // a dual-stack wildcard listener independently of DEVICE_MTLS_HOST.
      userPortalHost: process.env.TRUSTED_USER_PORTAL_HOST?.trim() || '::',
      browserPortalPort,
      browserPortalHost:
        process.env.TRUSTED_BROWSER_PORTAL_HOST?.trim() || '::',
      userPortalLifetimeMs:
        (Number(process.env.TRUSTED_DEVICE_SESSION_TTL_MINUTES ?? '480') + 1) *
        60_000,
      onUserPortalServer: (userPortalServer) =>
        app.get(SshTerminalGatewayService).attach(userPortalServer),
    });
  }
}

void bootstrap();
