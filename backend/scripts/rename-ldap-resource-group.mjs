import { existsSync, readFileSync } from 'node:fs';
import https from 'node:https';
import { isAbsolute, resolve } from 'node:path';

import { Client, escapeFilter } from 'ldapts';

const oldGroupName = 'password-manager-admins';
const newGroupName = 'privileged-resource-users';
const apply = process.argv.includes('--apply');
const backendRoot = resolve(import.meta.dirname, '..');
const environmentPath = resolve(backendRoot, '.env');

if (!existsSync(environmentPath)) {
  throw new Error(`Backend environment file was not found: ${environmentPath}`);
}

process.loadEnvFile(environmentPath);

function requireSetting(name) {
  const value = process.env[name]?.trim();

  if (!value) {
    throw new Error(`${name} is required`);
  }

  return value;
}

function normalizeDn(value) {
  return value.trim().replace(/\s*,\s*/g, ',').toLowerCase();
}

function resolveBackendPath(value) {
  return isAbsolute(value) ? value : resolve(backendRoot, value);
}

function requestVault(path, { method = 'GET', token, body } = {}) {
  const vaultAddress = requireSetting('VAULT_ADDR');
  const caPath = resolveBackendPath(requireSetting('VAULT_CA_PATH'));
  const payload = body === undefined ? undefined : JSON.stringify(body);

  return new Promise((resolveRequest, rejectRequest) => {
    const request = https.request(
      new URL(path, vaultAddress),
      {
        method,
        ca: readFileSync(caPath),
        rejectUnauthorized: true,
        headers: {
          ...(token ? { 'X-Vault-Token': token } : {}),
          ...(payload
            ? {
                'Content-Type': 'application/json',
                'Content-Length': Buffer.byteLength(payload),
              }
            : {}),
        },
      },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          const responseBody = Buffer.concat(chunks).toString('utf8');
          let parsedBody;

          try {
            parsedBody = responseBody ? JSON.parse(responseBody) : {};
          } catch {
            rejectRequest(new Error('Vault returned an invalid JSON response'));
            return;
          }

          if (
            response.statusCode === undefined ||
            response.statusCode < 200 ||
            response.statusCode >= 300
          ) {
            rejectRequest(
              new Error(
                `Vault API request failed with status ${response.statusCode}`,
              ),
            );
            return;
          }

          resolveRequest(parsedBody);
        });
      },
    );

    request.on('error', rejectRequest);

    if (payload) {
      request.write(payload);
    }

    request.end();
  });
}

async function readLdapManagementSecret() {
  const login = await requestVault('/v1/auth/approle/login', {
    method: 'POST',
    body: {
      role_id: requireSetting('VAULT_ROLE_ID'),
      secret_id: requireSetting('VAULT_SECRET_ID'),
    },
  });
  let token = login?.auth?.client_token;

  if (typeof token !== 'string' || token.length === 0) {
    throw new Error('Vault AppRole login did not return a client token');
  }

  try {
    const mount = requireSetting('LDAP_MANAGEMENT_VAULT_MOUNT');
    const path = requireSetting('LDAP_MANAGEMENT_VAULT_PATH');
    const expectedBindDn = requireSetting('LDAP_MANAGEMENT_BIND_DN');
    const response = await requestVault(`/v1/${mount}/data/${path}`, { token });
    const secret = response?.data?.data;

    if (
      typeof secret?.username !== 'string' ||
      normalizeDn(secret.username) !== normalizeDn(expectedBindDn) ||
      /^cn=admin(?:,|$)/i.test(normalizeDn(secret.username)) ||
      typeof secret?.password !== 'string' ||
      secret.password.length === 0
    ) {
      throw new Error('LDAP management secret in Vault has an invalid format');
    }

    return {
      bindDn: secret.username,
      password: secret.password,
    };
  } finally {
    token = '';
  }
}

async function findGroup(client, groupsDn, groupName) {
  const filter = escapeFilter`(&(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))(cn=${groupName}))`;
  const { searchEntries } = await client.search(groupsDn, {
    scope: 'sub',
    filter,
    attributes: ['cn', 'member', 'uniqueMember', 'memberUid'],
    sizeLimit: 2,
  });

  if (searchEntries.length > 1) {
    throw new Error(`More than one LDAP group has cn=${groupName}`);
  }

  return searchEntries[0];
}

function countMembers(group) {
  if (!group) {
    return 0;
  }

  for (const attribute of ['member', 'uniqueMember', 'memberUid']) {
    const value = group[attribute];

    if (Array.isArray(value)) {
      return value.length;
    }

    if (typeof value === 'string' && value.length > 0) {
      return 1;
    }
  }

  return 0;
}

async function main() {
  const ldapUrl = requireSetting('LDAP_URL');
  const groupsDn = requireSetting('LDAP_GROUPS_DN');
  const caPath = resolveBackendPath(requireSetting('LDAP_CA_PATH'));
  const management = await readLdapManagementSecret();
  const client = new Client({
    url: ldapUrl,
    connectTimeout: 5000,
    timeout: 5000,
    tlsOptions: {
      ca: readFileSync(caPath),
      rejectUnauthorized: true,
      servername: process.env.LDAP_TLS_SERVER_NAME?.trim() || 'ldap.corp.test',
    },
  });

  try {
    await client.bind(management.bindDn, management.password);
    const oldGroup = await findGroup(client, groupsDn, oldGroupName);
    const existingNewGroup = await findGroup(client, groupsDn, newGroupName);

    if (!oldGroup && existingNewGroup) {
      process.stdout.write(
        `LDAP group is already named ${newGroupName}; members: ${countMembers(existingNewGroup)}.\n`,
      );
      return;
    }

    if (!oldGroup) {
      throw new Error(`LDAP group ${oldGroupName} was not found`);
    }

    if (existingNewGroup) {
      throw new Error(
        `LDAP group ${newGroupName} already exists while ${oldGroupName} still exists`,
      );
    }

    if (!apply) {
      process.stdout.write(
        `Dry run: ${oldGroupName} can be renamed to ${newGroupName}; members: ${countMembers(oldGroup)}.\n`,
      );
      process.stdout.write('Run again with --apply to perform the rename.\n');
      return;
    }

    await client.modifyDN(oldGroup.dn, `cn=${newGroupName}`);

    const renamedGroup = await findGroup(client, groupsDn, newGroupName);
    const staleGroup = await findGroup(client, groupsDn, oldGroupName);

    if (!renamedGroup || staleGroup) {
      throw new Error('LDAP group rename verification failed');
    }

    process.stdout.write(
      `LDAP group renamed: ${oldGroupName} -> ${newGroupName}; members preserved: ${countMembers(renamedGroup)}.\n`,
    );
  } finally {
    management.password = '';
    await client.unbind().catch(() => undefined);
  }
}

await main();
