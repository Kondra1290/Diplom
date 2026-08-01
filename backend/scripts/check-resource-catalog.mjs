import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

import pg from 'pg';

process.loadEnvFile('.env');

function requireSetting(name) {
  const value = process.env[name];

  if (!value) {
    throw new Error(`Required environment setting is missing: ${name}`);
  }

  return value;
}

function encodePath(path) {
  return path
    .split('/')
    .filter(Boolean)
    .map((part) => encodeURIComponent(part))
    .join('/');
}

const vaultAddress = requireSetting('VAULT_ADDR').replace(/\/+$/, '');
const vaultCa = readFileSync(requireSetting('VAULT_CA_PATH'));

function requestVault(path, { method = 'GET', token, body } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const request = https.request(
      new URL(path, vaultAddress),
      {
        method,
        ca: vaultCa,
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
        timeout: 5000,
      },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          const responseBody = Buffer.concat(chunks).toString('utf8');

          if (
            response.statusCode === undefined ||
            response.statusCode < 200 ||
            response.statusCode >= 300
          ) {
            reject(
              new Error(`Vault returned HTTP ${response.statusCode ?? 0}`),
            );
            return;
          }

          try {
            resolve(responseBody ? JSON.parse(responseBody) : {});
          } catch {
            reject(new Error('Vault returned invalid JSON'));
          }
        });
      },
    );

    request.on('timeout', () => {
      request.destroy(new Error('Vault request timed out'));
    });
    request.on('error', reject);

    if (payload) {
      request.write(payload);
    }

    request.end();
  });
}

const { Client } = pg;
const database = new Client({
  host: requireSetting('PGHOST'),
  port: Number(requireSetting('PGPORT')),
  user: requireSetting('PGUSER'),
  password: requireSetting('PGPASSWORD'),
  database: requireSetting('PGDATABASE'),
  connectionTimeoutMillis: 5000,
});

await database.connect();

try {
  const resourceResult = await database.query(
    `SELECT code, vault_mount, vault_path, connector_type, target_url, session_ttl_seconds
       FROM resources
      WHERE active = true
      ORDER BY code`,
  );

  if (resourceResult.rows.length === 0) {
    throw new Error('The active resource catalog is empty');
  }

  const login = await requestVault('/v1/auth/approle/login', {
    method: 'POST',
    body: {
      role_id: requireSetting('VAULT_ROLE_ID'),
      secret_id: requireSetting('VAULT_SECRET_ID'),
    },
  });
  const token = login.auth?.client_token;

  if (!token) {
    throw new Error('Vault AppRole login did not return a token');
  }

  const vaultPaths = resourceResult.rows.map(
    (resource) =>
      `${resource.vault_mount}/data/${resource.vault_path}`,
  );
  const capabilityResponse = await requestVault(
    '/v1/sys/capabilities-self',
    {
      method: 'POST',
      token,
      body: { paths: vaultPaths },
    },
  );
  const checks = [];

  for (const resource of resourceResult.rows) {
    const vaultPath = `${resource.vault_mount}/data/${resource.vault_path}`;
    const capabilities =
      capabilityResponse[vaultPath] ??
      capabilityResponse.data?.[vaultPath] ??
      [];

    if (
      !['http_basic', 'grafana_basic_proxy'].includes(resource.connector_type) ||
      !resource.target_url ||
      resource.session_ttl_seconds < 60 ||
      resource.session_ttl_seconds > 3600
    ) {
      checks.push({
        resource: resource.code,
        vaultPath,
        status: 'invalid_connector_metadata',
      });
      continue;
    }

    if (!capabilities.includes('read')) {
      checks.push({
        resource: resource.code,
        vaultPath,
        status: 'missing_read_capability',
      });
      continue;
    }

    try {
      const response = await requestVault(
        `/v1/${encodeURIComponent(resource.vault_mount)}/data/${encodePath(
          resource.vault_path,
        )}`,
        { token },
      );
      const secret = response.data?.data;

      if (
        !secret ||
        typeof secret !== 'object' ||
        Array.isArray(secret) ||
        Object.keys(secret).length === 0
      ) {
        checks.push({
          resource: resource.code,
          vaultPath,
          status: 'empty_secret',
        });
        continue;
      }

      checks.push({
        resource: resource.code,
        vaultPath,
        status: 'ready',
        fieldCount: Object.keys(secret).length,
      });
    } catch (error) {
      checks.push({
        resource: resource.code,
        vaultPath,
        status: 'unavailable',
        error: error.message,
      });
    }
  }

  console.log(
    JSON.stringify(
      {
        activeResources: checks.length,
        checks,
        secretValuesPrinted: false,
      },
      null,
      2,
    ),
  );

  const failed = checks.filter((check) => check.status !== 'ready');

  if (failed.length > 0) {
    throw new Error(
      `Vault catalog consistency failed for ${failed.length} resource(s)`,
    );
  }
} finally {
  await database.end();
}
