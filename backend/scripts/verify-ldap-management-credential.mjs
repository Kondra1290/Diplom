import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';

import { Client } from 'ldapts';

const backendRoot = resolve(import.meta.dirname, '..');
const environmentPath = resolve(backendRoot, '.env');

function readArgument(name) {
  const index = process.argv.indexOf(name);
  const value = index >= 0 ? process.argv[index + 1]?.trim() : '';

  if (!value) {
    throw new Error(`${name} is required`);
  }

  return value;
}

function requireSetting(name) {
  const value = process.env[name]?.trim();

  if (!value) {
    throw new Error(`${name} is required in backend/.env`);
  }

  return value;
}

function normalizeDn(value) {
  return value.trim().replace(/\s*,\s*/g, ',').toLowerCase();
}

if (!existsSync(environmentPath)) {
  throw new Error(`Backend environment file was not found: ${environmentPath}`);
}

process.loadEnvFile(environmentPath);

const secretPath = resolve(readArgument('--secret-file'));
const secretBuffer = readFileSync(secretPath);
let credential;

try {
  credential = JSON.parse(secretBuffer.toString('utf8'));
} finally {
  secretBuffer.fill(0);
}

const expectedBindDn = requireSetting('LDAP_MANAGEMENT_BIND_DN');
const ldapUrl = requireSetting('LDAP_URL');

if (!ldapUrl.toLowerCase().startsWith('ldaps://')) {
  throw new Error('LDAP_URL must use ldaps:// for management credentials');
}

if (
  typeof credential?.username !== 'string' ||
  normalizeDn(credential.username) !== normalizeDn(expectedBindDn) ||
  /^cn=admin(?:,|$)/i.test(normalizeDn(credential.username)) ||
  typeof credential.password !== 'string' ||
  credential.password.length === 0
) {
  throw new Error(
    'The supplied credential is not the configured restricted LDAP service account',
  );
}

const caSetting = requireSetting('LDAP_CA_PATH');
const caPath = isAbsolute(caSetting)
  ? caSetting
  : resolve(backendRoot, caSetting);

if (!existsSync(caPath)) {
  throw new Error(`LDAP CA certificate was not found: ${caPath}`);
}

const client = new Client({
  url: ldapUrl,
  connectTimeout: 5_000,
  timeout: 5_000,
  tlsOptions: {
    ca: readFileSync(caPath),
    rejectUnauthorized: true,
    servername: process.env.LDAP_TLS_SERVER_NAME?.trim() || 'ldap.corp.test',
  },
});

try {
  await client.bind(credential.username, credential.password);
  process.stdout.write('LDAP service-account credentials verified.\n');
} catch {
  throw new Error(
    'LDAP rejected the supplied service-account credentials. Enter the current password produced by prepare-pm-ldap-manager.sh.',
  );
} finally {
  credential.username = '';
  credential.password = '';
  credential = undefined;
  await client.unbind().catch(() => undefined);
}
