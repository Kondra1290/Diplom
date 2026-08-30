import { createDecipheriv, privateDecrypt } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { getVaultRuntimeConfiguration } from './runtime-config.mjs';

const root = resolve(import.meta.dirname, '..');
const vaultExecutable = resolve(import.meta.dirname, 'vault.exe');
const vaultRuntime = getVaultRuntimeConfiguration();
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
      ...vaultRuntime.clientEnvironment,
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

function isAllowedClientCidr(value) {
  const normalize = (entry) => {
    const candidate = String(entry).trim();

    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(candidate)) {
      return `${candidate}/32`;
    }

    if (candidate.includes(':') && !candidate.includes('/')) {
      return `${candidate}/128`;
    }

    return candidate;
  };

  const normalizedValue = normalize(value);
  return vaultRuntime.clientCidrs.some(
    (allowedCidr) => normalize(allowedCidr) === normalizedValue,
  );
}

function listSecretIdAccessors(roleName, token) {
  let output;
  try {
    output = runVault(
      ['list', '-format=json', `auth/approle/role/${roleName}/secret-id`],
      token,
    );
  } catch (error) {
    // Vault CLI exits with status 2 and no response body when the role has no
    // active SecretIDs. This is the expected steady state after the backend
    // consumes its single-use wrapped SecretID.
    if (error instanceof Error && error.message === 'Vault exited with 2') {
      return [];
    }
    throw error;
  }

  const parsed = JSON.parse(output);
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
  requireCondition(role.token_type === 'service', `${roleName}: token is not a renewable service token`);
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
    Number(role.token_period) > 0 && Number(role.token_period) <= maximumTokenTtlSeconds,
    `${roleName}: periodic token interval is missing or too long`,
  );
  requireCondition(
    Number(role.secret_id_num_uses) > 0 &&
      Number(role.secret_id_num_uses) <= maximumSecretIdUses,
    `${roleName}: SecretID usage limit is missing or too high`,
  );
  requireCondition(
    secretIdCidrs.length === vaultRuntime.clientCidrs.length &&
      secretIdCidrs.every(isAllowedClientCidr),
    `${roleName}: SecretID CIDR does not match VAULT_CLIENT_CIDRS`,
  );
  requireCondition(
    tokenCidrs.length === vaultRuntime.clientCidrs.length &&
      tokenCidrs.every(isAllowedClientCidr),
    `${roleName}: token CIDR does not match VAULT_CLIENT_CIDRS (${JSON.stringify(tokenCidrs)})`,
  );

  const accessors = listSecretIdAccessors(roleName, token);
  requireCondition(
    accessors.length <= 1,
    `${roleName}: expected at most one active SecretID, found ${accessors.length}`,
  );

  return {
    role: roleName,
    tokenType: role.token_type,
    tokenTtlSeconds: Number(role.token_period),
    secretIdMaximumUses: Number(role.secret_id_num_uses),
    secretIdTtlSeconds: Number(role.secret_id_ttl),
    activeSecretIds: accessors.length,
    cidrBound: true,
  };
}

let rootToken = readRootToken();

try {
  const auditDevices = JSON.parse(
    runVault(['audit', 'list', '-detailed', '-format=json'], rootToken),
  );
  const fileAudit = auditDevices['file/'];
  const syslogAudit = auditDevices['syslog/'];

  requireCondition(fileAudit?.type === 'file', 'Vault file audit device is disabled');
  requireCondition(
    fileAudit.options?.log_raw !== 'true',
    'Vault audit raw logging must be disabled',
  );
  requireCondition(syslogAudit?.type === 'syslog', 'Vault syslog audit device is disabled');
  requireCondition(
    syslogAudit.options?.log_raw !== 'true',
    'Vault syslog audit raw logging must be disabled',
  );

  const isLocalVault = ['localhost', '127.0.0.1', '::1'].includes(
    new URL(vaultRuntime.address).hostname,
  );
  if (isLocalVault) {
    requireCondition(existsSync(auditLogPath), 'Vault audit log file is missing');
    requireCondition(statSync(auditLogPath).size > 0, 'Vault audit log is empty');
  }

  const roles = [
    verifyRole('password-manager-backend', rootToken, 15 * 60, 7 * 24 * 60 * 60, 1000),
    verifyRole('password-manager-rotator', rootToken, 5 * 60, 7 * 24 * 60 * 60, 100),
  ];
  const pkiResponse = JSON.parse(
    runVault(['read', '-format=json', 'pki_int/roles/pam-client'], rootToken),
  );
  const pkiRole = pkiResponse.data ?? pkiResponse;
  const allowedDomains = pkiRole.allowed_domains ?? [];
  const allowedUriSans = pkiRole.allowed_uri_sans ?? [];
  requireCondition(
    pkiRole.allow_any_name === false,
    'pam-client PKI role must not allow arbitrary names',
  );
  requireCondition(
    allowedDomains.length === 1 &&
      allowedDomains[0] === 'pam-hardware-client.corp.test' &&
      pkiRole.allow_bare_domains === true &&
      pkiRole.allow_subdomains === false,
    'pam-client PKI role has an unexpected CN scope',
  );
  requireCondition(
    allowedUriSans.length === 1 && allowedUriSans[0] === 'urn:pam:user:*',
    'pam-client PKI role has an unexpected URI SAN scope',
  );
  requireCondition(
    pkiRole.client_flag === true && pkiRole.server_flag === false,
    'pam-client PKI role must issue ClientAuth-only certificates',
  );
  requireCondition(
    Number(pkiRole.max_ttl) > 0 && Number(pkiRole.max_ttl) <= 825 * 24 * 60 * 60,
    'pam-client PKI maximum TTL exceeds 825 days',
  );
  const backendPolicy = runVault(
    ['policy', 'read', 'backend-read'],
    rootToken,
  );
  requireCondition(
    backendPolicy.includes('path "pki_int/sign/pam-client"'),
    'backend-read policy cannot access the constrained PKI signing endpoint',
  );

  process.stdout.write(
    `${JSON.stringify(
      {
        audit: {
          enabled: true,
          devices: ['file/', 'syslog/'],
          rawLogging: false,
          logHasEvents: isLocalVault ? true : 'verified-on-vault-host',
        },
        pki: {
          mount: 'pki_int/',
          role: 'pam-client',
          commonName: 'pam-hardware-client.corp.test',
          uriSans: 'urn:pam:user:*',
          clientAuthenticationOnly: true,
          maximumValidityDays: 825,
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
