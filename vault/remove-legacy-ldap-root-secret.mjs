import { createDecipheriv, privateDecrypt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { getVaultRuntimeConfiguration } from './runtime-config.mjs';

const projectRoot = resolve(import.meta.dirname, '..');
const vaultExecutable = resolve(import.meta.dirname, 'vault.exe');
const vaultRuntime = getVaultRuntimeConfiguration();
const privateKeyPath = resolve(projectRoot, 'backend/certs/server-key.pem');
const bootstrapPath = resolve(
  import.meta.dirname,
  'runtime/bootstrap.encrypted.json',
);

function readRootToken() {
  const envelope = JSON.parse(readFileSync(bootstrapPath, 'utf8'));
  const encryptionKey = privateDecrypt(
    { key: readFileSync(privateKeyPath), oaepHash: 'sha256' },
    Buffer.from(envelope.wrappedKey, 'base64'),
  );
  const decipher = createDecipheriv(
    'aes-256-gcm',
    encryptionKey,
    Buffer.from(envelope.initializationVector, 'base64'),
  );
  decipher.setAuthTag(Buffer.from(envelope.authenticationTag, 'base64'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
    decipher.final(),
  ]);

  try {
    const parsed = JSON.parse(plaintext.toString('utf8'));
    if (typeof parsed.root_token !== 'string' || !parsed.root_token) {
      throw new Error('Vault bootstrap does not contain a root token');
    }
    return parsed.root_token;
  } finally {
    encryptionKey.fill(0);
    plaintext.fill(0);
  }
}

function runVault(args, token, allowFailure = false) {
  const result = spawnSync(vaultExecutable, args, {
    cwd: projectRoot,
    encoding: 'utf8',
    env: {
      ...process.env,
      ...vaultRuntime.clientEnvironment,
      VAULT_TOKEN: token,
    },
  });

  if (result.status !== 0 && !allowFailure) {
    throw new Error(result.stderr.trim() || `Vault exited with ${result.status}`);
  }

  return result;
}

let rootToken = readRootToken();

try {
  const replacement = runVault(
    ['kv', 'get', '-format=json', '-mount=secret', 'ldap-service-account'],
    rootToken,
  );
  const replacementData = JSON.parse(replacement.stdout)?.data?.data;

  if (
    replacementData?.username !==
      'uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test' ||
    typeof replacementData?.password !== 'string' ||
    !replacementData.password
  ) {
    throw new Error(
      'The restricted LDAP service-account secret is missing or invalid',
    );
  }

  replacementData.username = '';
  replacementData.password = '';
  runVault(
    ['kv', 'metadata', 'delete', '-mount=secret', 'ldap-management'],
    rootToken,
  );

  const legacy = runVault(
    ['kv', 'get', '-format=json', '-mount=secret', 'ldap-management'],
    rootToken,
    true,
  );

  if (legacy.status === 0) {
    throw new Error('Legacy LDAP RootDN secret still exists');
  }

  process.stdout.write(
    'All versions of the legacy secret/ldap-management secret were destroyed.\n',
  );
} finally {
  rootToken = '';
}
