import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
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

const root = resolve(import.meta.dirname, '../..');
const migrationDirectory = resolve(root, 'database');
const migrationFiles = readdirSync(migrationDirectory)
  .filter((name) => /^\d{3}-[A-Za-z0-9._-]+\.sql$/.test(name))
  .sort();

if (migrationFiles.length === 0) {
  throw new Error('No numbered SQL migrations were found');
}

const expectedMigrations = new Map(
  migrationFiles.map((name) => {
    const version = name.replace(/\.sql$/, '');
    const checksum = createHash('sha256')
      .update(readFileSync(resolve(migrationDirectory, name)))
      .digest('hex');

    return [version, checksum];
  }),
);

const { Client } = pg;
const database = new Client({
  host: requireSetting('PGHOST'),
  port: Number(requireSetting('PGPORT')),
  user: requireSetting('PGUSER'),
  password: requireSetting('PGPASSWORD'),
  database: requireSetting('PGDATABASE'),
  connectionTimeoutMillis: 5000,
});
const checks = [];

function addCheck(name, passed, details) {
  checks.push({ name, passed, details });
}

await database.connect();

try {
  const tableResult = await database.query(
    `SELECT table_name
       FROM information_schema.tables
      WHERE table_schema = 'public'`,
  );
  const actualTables = new Set(tableResult.rows.map((row) => row.table_name));
  const requiredTables = [
    'resources',
    'access_requests',
    'audit_logs',
    'audit_event_types',
    'audit_sources',
    'audit_results',
    'audit_severity_levels',
    'audit_actions',
    'audit_object_types',
    'revoked_client_certificates',
    'schema_migrations',
  ];
  const missingTables = requiredTables.filter(
    (table) => !actualTables.has(table),
  );
  addCheck(
    'required_tables',
    missingTables.length === 0,
    missingTables.length === 0
      ? `${requiredTables.length} required tables found`
      : `missing: ${missingTables.join(', ')}`,
  );

  const migrationResult = await database.query(
    `SELECT version, checksum_sha256
       FROM schema_migrations
      ORDER BY version`,
  );
  const registeredMigrations = new Map(
    migrationResult.rows.map((row) => [
      row.version,
      row.checksum_sha256.trim().toLowerCase(),
    ]),
  );
  const migrationProblems = [];

  for (const [version, checksum] of expectedMigrations) {
    const registeredChecksum = registeredMigrations.get(version);

    if (!registeredChecksum) {
      migrationProblems.push(`${version}: not registered`);
    } else if (registeredChecksum !== checksum) {
      migrationProblems.push(`${version}: checksum mismatch`);
    }
  }

  for (const version of registeredMigrations.keys()) {
    if (!expectedMigrations.has(version)) {
      migrationProblems.push(`${version}: SQL file is missing`);
    }
  }

  addCheck(
    'migration_registry',
    migrationProblems.length === 0,
    migrationProblems.length === 0
      ? `${expectedMigrations.size} migrations verified`
      : migrationProblems.join('; '),
  );

  const sensitiveColumnResult = await database.query(
    `SELECT table_name, column_name
       FROM information_schema.columns
      WHERE table_schema = 'public'
        AND column_name ~* '(password|secret|token|private.?key|credential)'
        AND NOT (table_name = 'resources' AND column_name = 'credential_reference_id')
      ORDER BY table_name, column_name`,
  );
  addCheck(
    'no_sensitive_value_columns',
    sensitiveColumnResult.rows.length === 0,
    sensitiveColumnResult.rows.length === 0
      ? 'no sensitive-value columns found'
      : sensitiveColumnResult.rows
          .map((row) => `${row.table_name}.${row.column_name}`)
          .join(', '),
  );

  const invalidStatusResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM access_requests
      WHERE status NOT IN ('PENDING', 'ALLOWED', 'DENIED', 'ISSUED', 'ACTIVE', 'CLOSED', 'ERROR')`,
  );
  addCheck(
    'valid_access_request_statuses',
    invalidStatusResult.rows[0].count === 0,
    `${invalidStatusResult.rows[0].count} invalid rows`,
  );

  const stalePendingResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM access_requests
      WHERE status = 'PENDING'
        AND requested_at < now() - interval '5 minutes'`,
  );
  addCheck(
    'no_stale_pending_requests',
    stalePendingResult.rows[0].count === 0,
    `${stalePendingResult.rows[0].count} stale rows`,
  );

  const incompleteIssuedResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM access_requests request
      WHERE request.status = 'ISSUED'
        AND NOT EXISTS (
          SELECT 1
            FROM audit_logs log
            JOIN audit_event_types event_type
              ON event_type.id = log.event_type_id
           WHERE log.correlation_id = request.correlation_id
             AND event_type.code = 'SECRET_ISSUED'
        )`,
  );
  addCheck(
    'issued_requests_have_audit',
    incompleteIssuedResult.rows[0].count === 0,
    `${incompleteIssuedResult.rows[0].count} incomplete rows`,
  );

  const incompleteActiveResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM access_requests request
      WHERE request.status = 'ACTIVE'
        AND NOT EXISTS (
          SELECT 1
            FROM audit_logs log
            JOIN audit_event_types event_type
              ON event_type.id = log.event_type_id
           WHERE log.correlation_id = request.correlation_id
             AND event_type.code = 'SESSION_OPENED'
        )`,
  );
  addCheck(
    'active_sessions_have_audit',
    incompleteActiveResult.rows[0].count === 0,
    `${incompleteActiveResult.rows[0].count} incomplete rows`,
  );

  const incompleteClosedResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM access_requests request
      WHERE request.status = 'CLOSED'
        AND NOT EXISTS (
          SELECT 1
            FROM audit_logs log
            JOIN audit_event_types event_type
              ON event_type.id = log.event_type_id
           WHERE log.correlation_id = request.correlation_id
             AND event_type.code IN ('SESSION_CLOSED', 'SESSION_EXPIRED')
        )`,
  );
  addCheck(
    'closed_sessions_have_audit',
    incompleteClosedResult.rows[0].count === 0,
    `${incompleteClosedResult.rows[0].count} incomplete rows`,
  );

  const incompleteDeniedResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM access_requests request
      WHERE request.status = 'DENIED'
        AND NOT EXISTS (
          SELECT 1
            FROM audit_logs log
            JOIN audit_event_types event_type
              ON event_type.id = log.event_type_id
           WHERE log.correlation_id = request.correlation_id
             AND event_type.code = 'OPA_DENY'
        )`,
  );
  addCheck(
    'denied_requests_have_audit',
    incompleteDeniedResult.rows[0].count === 0,
    `${incompleteDeniedResult.rows[0].count} incomplete rows`,
  );

  const invalidRevocationResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM revoked_client_certificates
      WHERE (active = true AND restored_at IS NOT NULL)
         OR (active = false AND restored_at IS NULL)`,
  );
  addCheck(
    'valid_certificate_revocations',
    invalidRevocationResult.rows[0].count === 0,
    `${invalidRevocationResult.rows[0].count} invalid rows`,
  );

  const invalidResourceResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM resources resource
       LEFT JOIN credential_references reference
         ON reference.id = resource.credential_reference_id
      WHERE resource.active = true
        AND (
          allowed_action <> 'open_session'
          OR reference.id IS NULL
          OR reference.active = false
          OR connector_type NOT IN ('http_basic', 'demo_cookie_proxy', 'grafana_basic_proxy', 'postgres_broker')
          OR target_url IS NULL
          OR target_url = ''
          OR session_ttl_seconds NOT BETWEEN 60 AND 3600
        )`,
  );
  addCheck(
    'valid_active_resources',
    invalidResourceResult.rows[0].count === 0,
    `${invalidResourceResult.rows[0].count} invalid rows`,
  );

  const allowedTargets = new Set(
    requireSetting('ACCESS_TARGET_ALLOWLIST')
      .split(',')
      .map((value) => value.trim().toLowerCase())
      .filter(Boolean),
  );
  const targetResult = await database.query(
    `SELECT code, connector_type, target_url
       FROM resources
      WHERE active = true`,
  );
  const invalidTargets = targetResult.rows.filter((resource) => {
    try {
      const url = new URL(resource.target_url);

      if (resource.connector_type === 'postgres_broker') {
        return !(
          url.protocol === 'postgresql:' &&
          ['127.0.0.1', 'localhost', '::1'].includes(url.hostname)
        );
      }

      const authority = `${url.hostname.toLowerCase()}:${
        url.port || (url.protocol === 'https:' ? '443' : '80')
      }`;

      return !allowedTargets.has(authority);
    } catch {
      return true;
    }
  });
  addCheck(
    'active_resource_targets_allowlisted',
    invalidTargets.length === 0,
    invalidTargets.length === 0
      ? 'all active resource targets are allowlisted'
      : invalidTargets.map((resource) => resource.code).join(', '),
  );

  console.log(JSON.stringify({ checks }, null, 2));

  const failed = checks.filter((check) => !check.passed);

  if (failed.length > 0) {
    throw new Error(`Database integrity failed: ${failed.length} check(s)`);
  }
} finally {
  await database.end();
}
