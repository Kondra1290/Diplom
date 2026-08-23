import { createDecipheriv, privateDecrypt } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const vaultExecutable = resolve(import.meta.dirname, 'vault.exe');
const caPath = resolve(root, 'backend/certs/ca-cert.pem');
const privateKeyPath = resolve(root, 'backend/certs/server-key.pem');
const bootstrapPath = resolve(
  import.meta.dirname,
  'runtime/bootstrap.encrypted.json',
);
const auditLogPath = resolve(import.meta.dirname, 'runtime/audit/vault-audit.log');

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
      throw new Error('Encrypted bootstrap does not contain a root token');
    }

    return parsed.root_token;
  } finally {
    encryptionKey.fill(0);
    plaintext.fill(0);
  }
}

function runVault(args, token) {
  const result = spawnSync(vaultExecutable, args, {
    cwd: root,
    encoding: 'utf8',
    env: {
      ...process.env,
      VAULT_ADDR: 'https://localhost:8300',
      VAULT_CACERT: caPath,
      VAULT_TOKEN: token,
    },
  });

  if (result.status !== 0) {
    throw new Error(result.stderr.trim() || `Vault exited with ${result.status}`);
  }

  return result.stdout;
}

function requireCondition(condition, message) {
  if (!condition) throw new Error(message);
}

function isLoopbackCidr(value) {
  return ['127.0.0.1', '127.0.0.1/32', '::1', '::1/128'].includes(value);
}

function listSecretIdAccessors(roleName, token) {
  const parsed = JSON.parse(
    runVault(
      ['list', '-format=json', `auth/approle/role/${roleName}/secret-id`],
      token,
    ),
  );
  const accessors = Array.isArray(parsed) ? parsed : (parsed.data?.keys ?? []);

  requireCondition(Array.isArray(accessors), `${roleName}: invalid SecretID list`);
  return accessors;
}

function verifyRole(
  roleName,
  token,
  maximumTokenTtlSeconds,
  maximumSecretIdTtlSeconds,
  maximumSecretIdUses,
) {
  const response = JSON.parse(
    runVault(['read', '-format=json', `auth/approle/role/${roleName}`], token),
  );
  const role = response.data ?? response;
  const secretIdCidrs = role.secret_id_bound_cidrs ?? [];
  const tokenCidrs = role.token_bound_cidrs ?? [];

  requireCondition(role.bind_secret_id === true, `${roleName}: SecretID is not required`);
  requireCondition(role.token_type === 'batch', `${roleName}: token is not batch`);
  requireCondition(
    Number(role.secret_id_ttl) > 0 &&
      Number(role.secret_id_ttl) <= maximumSecretIdTtlSeconds,
    `${roleName}: SecretID TTL is missing or too long`,
  );
  requireCondition(
    role.token_no_default_policy === true,
    `${roleName}: default policy is still attached`,
  );
  requireCondition(role.local_secret_ids === true, `${roleName}: SecretIDs are not local`);
  requireCondition(
    Number(role.token_ttl) > 0 && Number(role.token_ttl) <= maximumTokenTtlSeconds,
    `${roleName}: token TTL is too long`,
  );
  requireCondition(
    Number(role.token_max_ttl) > 0 &&
      Number(role.token_max_ttl) <= maximumTokenTtlSeconds,
    `${roleName}: token maximum TTL is too long`,
  );
  requireCondition(
    Number(role.secret_id_num_uses) > 0 &&
      Number(role.secret_id_num_uses) <= maximumSecretIdUses,
    `${roleName}: SecretID usage limit is missing or too high`,
  );
  requireCondition(
    secretIdCidrs.every(isLoopbackCidr),
    `${roleName}: SecretID CIDR is not restricted to loopback`,
  );
  requireCondition(
    tokenCidrs.every(isLoopbackCidr),
    `${roleName}: token CIDR is not restricted to loopback (${JSON.stringify(tokenCidrs)})`,
  );

  const accessors = listSecretIdAccessors(roleName, token);
  requireCondition(
    accessors.length === 1,
    `${roleName}: expected exactly one active SecretID, found ${accessors.length}`,
  );

  return {
    role: roleName,
    tokenType: role.token_type,
    tokenTtlSeconds: Number(role.token_ttl),
    secretIdMaximumUses: Number(role.secret_id_num_uses),
    secretIdTtlSeconds: Number(role.secret_id_ttl),
    activeSecretIds: accessors.length,
    loopbackBound: true,
  };
}

let rootToken = readRootToken();

try {
  const auditDevices = JSON.parse(
    runVault(['audit', 'list', '-detailed', '-format=json'], rootToken),
  );
  const fileAudit = auditDevices['file/'];

  requireCondition(fileAudit?.type === 'file', 'Vault file audit device is disabled');
  requireCondition(
    fileAudit.options?.log_raw !== 'true',
    'Vault audit raw logging must be disabled',
  );
  requireCondition(existsSync(auditLogPath), 'Vault audit log file is missing');
  requireCondition(statSync(auditLogPath).size > 0, 'Vault audit log is empty');

  const roles = [
    verifyRole('password-manager-backend', rootToken, 15 * 60, 7 * 24 * 60 * 60, 1000),
    verifyRole('password-manager-rotator', rootToken, 5 * 60, 7 * 24 * 60 * 60, 100),
  ];

  process.stdout.write(
    `${JSON.stringify(
      {
        audit: {
          enabled: true,
          rawLogging: false,
          logHasEvents: true,
        },
        roles,
      },
      null,
      2,
    )}\n`,
  );
} finally {
  rootToken = '';
}
