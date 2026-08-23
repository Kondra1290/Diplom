import { createDecipheriv, privateDecrypt } from 'node:crypto';
import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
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
const policyPath = resolve(import.meta.dirname, 'backend-rotate.hcl');
const environmentPath = resolve(root, 'backend/.env');
const roleName = 'password-manager-rotator';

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
      VAULT_ADDR: 'https://localhost:8300',
      VAULT_CACERT: caPath,
      VAULT_TOKEN: token,
    },
  });

  if (result.status !== 0 && !allowFailure) {
    throw new Error(result.stderr.trim() || `Vault exited with ${result.status}`);
  }

  return result;
}

function listAccessors(token) {
  const result = runVault(
    ['list', '-format=json', `auth/approle/role/${roleName}/secret-id`],
    token,
    true,
  );
  if (result.status !== 0) return [];
  const parsed = JSON.parse(result.stdout);
  return Array.isArray(parsed) ? parsed : (parsed.data?.keys ?? []);
}

function configure(token) {
  const auth = JSON.parse(runVault(['auth', 'list', '-format=json'], token).stdout);
  if (!auth['approle/']) runVault(['auth', 'enable', 'approle'], token);
  let previousAccessors = listAccessors(token);
  const existingRoleResult = runVault(
    ['read', '-format=json', `auth/approle/role/${roleName}`],
    token,
    true,
  );
  let roleExists = existingRoleResult.status === 0;

  if (roleExists) {
    const existingRole = JSON.parse(existingRoleResult.stdout).data ?? {};

    if (existingRole.local_secret_ids !== true) {
      runVault(['delete', `auth/approle/role/${roleName}`], token);
      previousAccessors = [];
      roleExists = false;
    }
  }
  runVault(['policy', 'write', 'backend-rotate', policyPath], token);
  const roleArguments = [
      'write',
      `auth/approle/role/${roleName}`,
      'bind_secret_id=true',
      'token_policies=backend-rotate',
      'token_type=batch',
      'token_ttl=5m',
      'token_max_ttl=5m',
      'token_no_default_policy=true',
      'secret_id_ttl=168h',
      'secret_id_num_uses=100',
      'secret_id_bound_cidrs=127.0.0.1/32,::1/128',
      'token_bound_cidrs=127.0.0.1/32,::1/128',
    ];
  if (!roleExists) roleArguments.push('local_secret_ids=true');
  runVault(roleArguments, token);

  const roleId = runVault(
    ['read', '-field=role_id', `auth/approle/role/${roleName}/role-id`],
    token,
  ).stdout.trim();
  const secretResponse = JSON.parse(
    runVault(
      ['write', '-f', '-format=json', `auth/approle/role/${roleName}/secret-id`],
      token,
    ).stdout,
  );
  const secretId = (secretResponse.data ?? secretResponse).secret_id;
  const secretIdAccessor = (secretResponse.data ?? secretResponse).secret_id_accessor;

  if (!roleId || !secretId || !secretIdAccessor) {
    throw new Error('Vault did not return rotator credentials');
  }
  return { roleId, secretId, secretIdAccessor, previousAccessors };
}

function verifyCredentials(roleId, secretId) {
  const result = runVault(
    [
      'write',
      '-format=json',
      'auth/approle/login',
      `role_id=${roleId}`,
      `secret_id=${secretId}`,
    ],
    '',
  );
  const response = JSON.parse(result.stdout);
  const clientToken = response.auth?.client_token;
  if (!clientToken) throw new Error('Vault did not issue a rotator token');
}

function updateEnvironment(roleId, secretId) {
  const stamp = new Date().toISOString().replaceAll(':', '').replaceAll('-', '').replace(/\..+$/, '').replace('T', '-');
  const backupPath = `${environmentPath}.backup-${stamp}`;
  copyFileSync(environmentPath, backupPath);
  const lines = readFileSync(environmentPath, 'utf8')
    .split(/\r?\n/)
    .filter(
      (line) =>
        !line.startsWith('VAULT_ROTATION_ROLE_ID=') &&
        !line.startsWith('VAULT_ROTATION_SECRET_ID='),
    );
  const addressIndex = lines.findLastIndex((line) => line.startsWith('VAULT_ADDR='));
  if (addressIndex < 0) throw new Error('VAULT_ADDR is missing from backend/.env');
  lines.splice(
    addressIndex + 1,
    0,
    `VAULT_ROTATION_ROLE_ID=${roleId}`,
    `VAULT_ROTATION_SECRET_ID=${secretId}`,
  );
  writeFileSync(environmentPath, `${lines.join('\n')}\n`, 'utf8');
  return backupPath;
}

const bootstrap = readBootstrap();
const configured = configure(bootstrap.root_token);
verifyCredentials(configured.roleId, configured.secretId);
const backup = updateEnvironment(configured.roleId, configured.secretId);

for (const accessor of configured.previousAccessors) {
  if (accessor === configured.secretIdAccessor) continue;
  runVault(
    [
      'write',
      `auth/approle/role/${roleName}/secret-id-accessor/destroy`,
      `secret_id_accessor=${accessor}`,
    ],
    bootstrap.root_token,
  );
}

verifyCredentials(configured.roleId, configured.secretId);

bootstrap.root_token = '';
process.stdout.write(
  `Vault rotation AppRole configured. Previous SecretIDs revoked. Environment backup: ${backup}\n`,
);
