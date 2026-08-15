import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';

import { ConfigService } from '@nestjs/config';

export interface PostgresTlsSettings {
  mode: string;
  caPath: string;
  certPath: string;
  keyPath: string;
  serverName: string;
}

export interface PostgresTlsOptions {
  ca: Buffer;
  cert?: Buffer;
  key?: Buffer;
  rejectUnauthorized: true;
  minVersion: 'TLSv1.2';
  servername: string;
}

export function createPostgresTlsOptions(
  configService: ConfigService,
  host: string,
  settings: PostgresTlsSettings,
): false | PostgresTlsOptions {
  const mode = configService
    .get<string>(settings.mode, 'disable')
    .trim()
    .toLowerCase();

  if (mode === 'disable') {
    if (
      configService.get<string>('NODE_ENV') === 'production' &&
      !isLoopbackHost(host)
    ) {
      throw new Error(
        `${settings.mode}=verify-full is required for a non-loopback PostgreSQL host`,
      );
    }

    return false;
  }

  if (mode !== 'verify-full') {
    throw new Error(`${settings.mode} must be disable or verify-full`);
  }

  const ca = readConfiguredFile(configService, settings.caPath, true);
  const cert = readConfiguredFile(configService, settings.certPath, false);
  const key = readConfiguredFile(configService, settings.keyPath, false);

  if (Boolean(cert) !== Boolean(key)) {
    throw new Error(
      `${settings.certPath} and ${settings.keyPath} must be configured together`,
    );
  }

  if (!ca) {
    throw new Error(`${settings.caPath} is required for verify-full`);
  }

  return {
    ca,
    cert,
    key,
    rejectUnauthorized: true,
    minVersion: 'TLSv1.2',
    servername: configService.get<string>(settings.serverName, host),
  };
}

function readConfiguredFile(
  configService: ConfigService,
  settingName: string,
  required: boolean,
): Buffer | undefined {
  const configuredPath = configService.get<string>(settingName)?.trim();

  if (!configuredPath) {
    if (required) {
      throw new Error(`${settingName} is required for verify-full`);
    }

    return undefined;
  }

  const resolvedPath = isAbsolute(configuredPath)
    ? configuredPath
    : resolve(process.cwd(), configuredPath);

  if (!existsSync(resolvedPath)) {
    throw new Error(`${settingName} file was not found: ${resolvedPath}`);
  }

  return readFileSync(resolvedPath);
}

function isLoopbackHost(host: string): boolean {
  return ['127.0.0.1', 'localhost', '::1'].includes(host.trim().toLowerCase());
}
