import { createDecipheriv, privateDecrypt } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { getVaultRuntimeConfiguration } from './runtime-config.mjs';

const root = resolve(import.meta.dirname, '..');
const vaultExecutable = resolve(import.meta.dirname, 'vault.exe');
const privateKeyPath = resolve(root, 'backend/certs/server-key.pem');
const bootstrapPath = resolve(
  import.meta.dirname,
  'runtime/bootstrap.encrypted.json',
);
const vaultRuntime = getVaultRuntimeConfiguration();
const localAuditLogPath = resolve(
  import.meta.dirname,
  'runtime/audit/vault-audit.log',
);
const isLocalVault = ['localhost', '127.0.0.1', '::1'].includes(
  new URL(vaultRuntime.address).hostname,
);
const auditLogPath =
  vaultRuntime.settings.get('VAULT_AUDIT_FILE_PATH') ||
  (isLocalVault ? localAuditLogPath : '/var/log/vault/audit/vault-audit.log');

function readBootstrap() {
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
    return JSON.parse(plaintext.toString('utf8'));
  } finally {
    encryptionKey.fill(0);
    plaintext.fill(0);
  }
}

function runVault(args, token, allowFailure = false) {
  const result = spawnSync(vaultExecutable, args, {
    cwd: root,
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

const bootstrap = readBootstrap();
const auditList = runVault(['audit', 'list', '-format=json'], bootstrap.root_token);
const enabled = JSON.parse(auditList.stdout);

if (!enabled['file/']) {
  if (isLocalVault) {
    mkdirSync(dirname(auditLogPath), { recursive: true });
  }
  runVault(
    [
      'audit',
      'enable',
      'file',
      `file_path=${auditLogPath}`,
      'log_raw=false',
      'hmac_accessor=true',
    ],
    bootstrap.root_token,
  );
} else {
  const configuredAudit = enabled['file/'];

  if (
    configuredAudit.type !== 'file' ||
    configuredAudit.options?.log_raw === 'true'
  ) {
    throw new Error(
      'Existing Vault file audit device has unsafe settings; reconfigure it before startup',
    );
  }
}

if (!enabled['syslog/']) {
  runVault(
    [
      'audit',
      'enable',
      '-path=syslog',
      'syslog',
      'tag=vault-audit-secondary',
      'facility=AUTH',
      'log_raw=false',
      'hmac_accessor=true',
    ],
    bootstrap.root_token,
  );
} else {
  const configuredAudit = enabled['syslog/'];

  if (
    configuredAudit.type !== 'syslog' ||
    configuredAudit.options?.log_raw === 'true'
  ) {
    throw new Error(
      'Existing Vault syslog audit device has unsafe settings; reconfigure it before startup',
    );
  }
}

bootstrap.root_token = '';
process.stdout.write(
  [
    'Vault file and syslog audit devices are enabled.',
    `Audit log path: ${auditLogPath}`,
    'Secondary audit device: local syslog tag vault-audit-secondary.',
    'Raw secret values are not logged by Vault audit.',
    '',
  ].join('\n'),
);
