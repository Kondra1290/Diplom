import { existsSync, readFileSync } from 'node:fs';

import { Logger, ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';

import { AppModule } from './app.module';
import { securityHeadersMiddleware } from './security/security-headers.middleware';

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
  };
}

async function bootstrap(): Promise<void> {
  loadLocalEnvironment();

  const httpsOptions = createHttpsOptions();
  const frontendOrigins = (
    process.env.FRONTEND_ORIGINS ??
    'https://localhost:5173,https://127.0.0.1:5173'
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

  const app = await NestFactory.create(AppModule, {
    httpsOptions,
  });

  app.use(securityHeadersMiddleware);

  app.enableCors({
    origin: frontendOrigins,
  });

  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
    }),
  );

  await app.listen(process.env.PORT ?? 3000);
}

void bootstrap();
