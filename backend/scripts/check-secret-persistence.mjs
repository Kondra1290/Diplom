import { readFileSync, readdirSync, statSync } from 'node:fs';
import https from 'node:https';
import { join, relative, resolve } from 'node:path';
import process from 'node:process';

import pg from 'pg';

import { createPostgresClientConfig } from './postgres-client-config.mjs';

process.loadEnvFile('.env');

const projectRoot = resolve(import.meta.dirname, '../..');
const maximumFileSize = 20 * 1024 * 1024;
const sensitiveKeyPattern =
  /(^|[_-])(password|passwd|secret|token|api[_-]?key|private[_-]?key)($|[_-])/i;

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

function quoteIdentifier(value) {
  return `"${String(value).replaceAll('"', '""')}"`;
}

const vaultAddress = requireSetting('VAULT_ADDR').replace(/\/+$/, '');
const vaultCa = readFileSync(requireSetting('VAULT_CA_PATH'));

function requestVault(path, { method = 'GET', token, body } = {}) {
  return new Promise((resolveRequest, rejectRequest) => {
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
          const responseBuffer = Buffer.concat(chunks);

          try {
            if (
              response.statusCode === undefined ||
              response.statusCode < 200 ||
              response.statusCode >= 300
            ) {
              rejectRequest(
                new Error(`Vault returned HTTP ${response.statusCode ?? 0}`),
              );
              return;
            }

            resolveRequest(
              responseBuffer.length > 0
                ? JSON.parse(responseBuffer.toString('utf8'))
                : {},
            );
          } catch {
            rejectRequest(new Error('Vault returned invalid JSON'));
          } finally {
            responseBuffer.fill(0);
            for (const chunk of chunks) {
              chunk.fill(0);
            }
          }
        });
      },
    );

    request.on('timeout', () => {
      request.destroy(new Error('Vault request timed out'));
    });
    request.on('error', rejectRequest);

    if (payload) {
      request.write(payload);
    }

    request.end();
  });
}

function collectFiles(directory) {
  const files = [];

  function walk(current) {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, entry.name);

      if (entry.isDirectory()) {
        walk(path);
      } else if (entry.isFile() && statSync(path).size <= maximumFileSize) {
        files.push(path);
      }
    }
  }

  try {
    walk(directory);
  } catch (error) {
    if (error?.code !== 'ENOENT') {
      throw error;
    }
  }

  return files;
}

function containsAnySecret(buffer, secretBuffers) {
  return secretBuffers.some(
    (secret) => secret.length >= 4 && buffer.indexOf(secret) !== -1,
  );
}

function isUnambiguousSearchValue(value) {
  const text = String(value);
  const characterClasses = [
    /\p{Ll}/u,
    /\p{Lu}/u,
    /\p{N}/u,
    /[^\p{L}\p{N}]/u,
  ].filter((pattern) => pattern.test(text)).length;

  return text.length >= 24 || (text.length >= 12 && characterClasses >= 3);
}

const { Client } = pg;
const database = new Client(createPostgresClientConfig());
const secretBuffers = [];
let sensitiveValuesInspected = 0;
let weakOrAmbiguousValuesExcluded = 0;
let vaultToken;

await database.connect();

try {
  const references = await database.query(
    `SELECT DISTINCT resource.code, reference.vault_mount, reference.vault_path
       FROM resources resource
       JOIN credential_references reference
         ON reference.id = resource.credential_reference_id
      WHERE reference.active = true
      ORDER BY resource.code`,
  );
  const login = await requestVault('/v1/auth/approle/login', {
    method: 'POST',
    body: {
      role_id: requireSetting('VAULT_ROLE_ID'),
      secret_id: requireSetting('VAULT_SECRET_ID'),
    },
  });
  vaultToken = login.auth?.client_token;

  if (!vaultToken) {
    throw new Error('Vault AppRole login did not return a token');
  }

  for (const reference of references.rows) {
    const suffixes =
      reference.code === 'postgres-demo' ? ['petrov', 'ivanov'] : [''];

    for (const suffix of suffixes) {
      const vaultPath = [
        reference.vault_mount,
        'data',
        reference.vault_path,
        suffix,
      ]
        .filter(Boolean)
        .join('/');
      const response = await requestVault(`/v1/${encodePath(vaultPath)}`, {
        token: vaultToken,
      });
      const values = response.data?.data;

      if (!values || typeof values !== 'object' || Array.isArray(values)) {
        throw new Error(
          `Vault returned an invalid secret object for ${reference.code}`,
        );
      }

      for (const [key, value] of Object.entries(values)) {
        if (
          sensitiveKeyPattern.test(key) &&
          (typeof value === 'string' || typeof value === 'number')
        ) {
          sensitiveValuesInspected += 1;

          if (!isUnambiguousSearchValue(value)) {
            weakOrAmbiguousValuesExcluded += 1;
            continue;
          }

          const buffer = Buffer.from(String(value), 'utf8');

          if (buffer.length >= 4) {
            secretBuffers.push(buffer);
          } else {
            buffer.fill(0);
          }
        }
      }
    }
  }

  if (sensitiveValuesInspected === 0) {
    throw new Error('No sensitive Vault values were available for the check');
  }

  const databaseColumns = await database.query(
    `SELECT table_name, column_name
       FROM information_schema.columns
      WHERE table_schema = 'public'
        AND data_type IN ('text', 'character varying', 'character', 'json', 'jsonb')
      ORDER BY table_name, ordinal_position`,
  );
  const databaseMatches = [];
  let databaseValuesScanned = 0;

  for (const column of databaseColumns.rows) {
    const result = await database.query(
      `SELECT ${quoteIdentifier(column.column_name)}::text AS value
         FROM ${quoteIdentifier(column.table_name)}
        WHERE ${quoteIdentifier(column.column_name)} IS NOT NULL`,
    );

    for (const row of result.rows) {
      const candidate = Buffer.from(row.value, 'utf8');
      databaseValuesScanned += 1;

      if (containsAnySecret(candidate, secretBuffers)) {
        databaseMatches.push(`${column.table_name}.${column.column_name}`);
      }

      candidate.fill(0);
    }
  }

  const runtimeLocations = [
    resolve(projectRoot, 'backend/logs'),
    resolve(projectRoot, 'backend/dist'),
    resolve(projectRoot, 'backend/.temp'),
    resolve(projectRoot, 'frontend/dist'),
    resolve(projectRoot, 'vault/logs'),
    resolve(projectRoot, 'vault/runtime/audit'),
    resolve(projectRoot, 'reports/demonstration-tests'),
  ];
  const files = runtimeLocations.flatMap(collectFiles);
  const fileMatches = [];

  for (const path of files) {
    const candidate = readFileSync(path);

    if (containsAnySecret(candidate, secretBuffers)) {
      fileMatches.push(relative(projectRoot, path));
    }

    candidate.fill(0);
  }

  const uniqueDatabaseMatches = [...new Set(databaseMatches)];

  console.log(
    JSON.stringify(
      {
        sensitiveVaultValuesInspected: sensitiveValuesInspected,
        unambiguousValuesSearched: secretBuffers.length,
        weakOrAmbiguousValuesExcluded,
        databaseValuesScanned,
        runtimeFilesScanned: files.length,
        plaintextMatches: {
          databaseLocations: uniqueDatabaseMatches,
          runtimeFiles: fileMatches,
        },
        secretValuesPrinted: false,
        warning:
          weakOrAmbiguousValuesExcluded > 0
            ? 'Short or dictionary-like sensitive values cannot be distinguished from legitimate text and should be rotated to random values.'
            : null,
        expectedProtectedBootstrapStorageExcluded: [
          'backend/.env',
          'backend/certs/*-key.pem',
          'vault/data',
        ],
        passed: uniqueDatabaseMatches.length === 0 && fileMatches.length === 0,
      },
      null,
      2,
    ),
  );

  if (uniqueDatabaseMatches.length > 0 || fileMatches.length > 0) {
    throw new Error('A Vault secret value persisted outside protected storage');
  }
} finally {
  if (vaultToken) {
    try {
      await requestVault('/v1/auth/token/revoke-self', {
        method: 'POST',
        token: vaultToken,
      });
    } catch {
      // AppRole uses short-lived batch tokens; expiry is the fallback cleanup.
    }
  }

  for (const secret of secretBuffers) {
    secret.fill(0);
  }

  vaultToken = undefined;
  await database.end();
}
