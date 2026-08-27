import { readFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';

const projectRoot = resolve(import.meta.dirname, '..');
const backendRoot = resolve(projectRoot, 'backend');
const environmentPath = resolve(backendRoot, '.env');

function readEnvironmentSettings() {
  const settings = new Map();

  for (const line of readFileSync(environmentPath, 'utf8').split(/\r?\n/)) {
    const match = line.match(/^\s*([^#=\s]+)\s*=\s*(.*)\s*$/);

    if (match) {
      settings.set(match[1], match[2].replace(/^['"]|['"]$/g, ''));
    }
  }

  return settings;
}

function resolveBackendPath(path) {
  return isAbsolute(path) ? path : resolve(backendRoot, path);
}

export function getVaultRuntimeConfiguration() {
  const settings = readEnvironmentSettings();
  const address = process.env.VAULT_ADDR || settings.get('VAULT_ADDR');
  const configuredCaPath =
    process.env.VAULT_CACERT ||
    settings.get('VAULT_CA_PATH') ||
    'certs/ca-cert.pem';

  if (!address) {
    throw new Error('VAULT_ADDR is missing from backend/.env');
  }

  const parsedAddress = new URL(address);
  if (parsedAddress.protocol !== 'https:') {
    throw new Error('VAULT_ADDR must use HTTPS');
  }

  const isLocal = ['localhost', '127.0.0.1', '::1'].includes(
    parsedAddress.hostname,
  );
  const clientCidrs = (
    process.env.VAULT_CLIENT_CIDRS ||
    settings.get('VAULT_CLIENT_CIDRS') ||
    (isLocal ? '127.0.0.1/32,::1/128' : '')
  )
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);

  if (clientCidrs.length === 0) {
    throw new Error('VAULT_CLIENT_CIDRS is required for a remote Vault');
  }

  return {
    address: parsedAddress.toString(),
    caPath: resolveBackendPath(configuredCaPath),
    clientEnvironment: {
      VAULT_ADDR: parsedAddress.toString(),
      VAULT_CACERT: resolveBackendPath(configuredCaPath),
    },
    settings,
    clientCidrs,
    clientCidrsValue: clientCidrs.join(','),
    isLocal,
  };
}
