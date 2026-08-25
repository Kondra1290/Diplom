import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';

const backendRoot = resolve(import.meta.dirname, '..');

export function createPostgresClientConfig(overrides = {}) {
  const host = overrides.host ?? requireSetting('PGHOST');

  return {
    host,
    port: overrides.port ?? Number(requireSetting('PGPORT')),
    user: overrides.user ?? requireSetting('PGUSER'),
    password: overrides.password ?? requireSetting('PGPASSWORD'),
    database: overrides.database ?? requireSetting('PGDATABASE'),
    connectionTimeoutMillis: overrides.connectionTimeoutMillis ?? 5_000,
    ssl: createPostgresSslOptions(host, overrides.sslPrefix ?? 'PGSSL'),
  };
}

export function createPostgresSslOptions(host, prefix = 'PGSSL') {
  const mode = (process.env[`${prefix}_MODE`] ?? 'disable')
    .trim()
    .toLowerCase();

  if (mode === 'disable') {
    if (
      process.env.NODE_ENV === 'production' &&
      !['127.0.0.1', 'localhost', '::1'].includes(host.trim().toLowerCase())
    ) {
      throw new Error(`${prefix}_MODE=verify-full is required for a non-loopback PostgreSQL host`);
    }

    return false;
  }

  if (mode !== 'verify-full') {
    throw new Error(`${prefix}_MODE must be disable or verify-full`);
  }

  const ca = readConfiguredFile(`${prefix}_CA_PATH`, true);
  const cert = readConfiguredFile(`${prefix}_CERT_PATH`, false);
  const key = readConfiguredFile(`${prefix}_KEY_PATH`, false);

  if (Boolean(cert) !== Boolean(key)) {
    throw new Error(
      `${prefix}_CERT_PATH and ${prefix}_KEY_PATH must be configured together`,
    );
  }

  return {
    ca,
    cert,
    key,
    rejectUnauthorized: true,
    minVersion: 'TLSv1.2',
    servername: process.env[`${prefix}_SERVER_NAME`]?.trim() || host,
  };
}

function readConfiguredFile(settingName, required) {
  const configuredPath = process.env[settingName]?.trim();

  if (!configuredPath) {
    if (required) throw new Error(`${settingName} is required for verify-full`);
    return undefined;
  }

  const path = isAbsolute(configuredPath)
    ? configuredPath
    : resolve(backendRoot, configuredPath);

  if (!existsSync(path)) {
    throw new Error(`${settingName} file was not found: ${path}`);
  }

  return readFileSync(path);
}

function requireSetting(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Required environment setting is missing: ${name}`);
  return value;
}
