import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import process from 'node:process';

import pg from 'pg';

import { createPostgresClientConfig } from './postgres-client-config.mjs';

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
const database = new Client(createPostgresClientConfig());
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
    'demo_client_certificate_revocations',
    'credential_references',
    'credential_rotation_jobs',
    'user_resource_access_policies',
    'hardware_tokens',
    'hardware_token_action_requests',
    'client_certificate_action_requests',
    'token_enrollment_requests',
    'token_setup_challenges',
    'trusted_devices',
    'trusted_device_enrollments',
    'trusted_device_enrollment_requests',
    'trusted_device_deletion_requests',
    'software_certificate_enrollments',
    'resource_health_statuses',
    'audit_checkpoint_delivery_state',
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

  const retiredPostgresAccessResult = await database.query(
    `SELECT
       EXISTS (
         SELECT 1
           FROM information_schema.columns
          WHERE table_schema = 'public'
            AND table_name = 'resources'
            AND column_name = 'dynamic_accounts'
       ) AS dynamic_column_exists,
       EXISTS (
         SELECT 1
           FROM credential_references
          WHERE vault_mount = 'secret'
            AND vault_path = 'postgres-demo/jit-manager'
       ) AS manager_reference_exists,
       EXISTS (
         SELECT 1
           FROM user_resource_access_policies
          WHERE resource_code = 'postgres-superuser-test'
       ) AS shared_superuser_assignment_exists`,
  );
  const retiredPostgresAccess = retiredPostgresAccessResult.rows[0];
  const retiredPostgresAccessRemoved =
    !actualTables.has('jit_account_leases') &&
    retiredPostgresAccess.dynamic_column_exists === false &&
    retiredPostgresAccess.manager_reference_exists === false &&
    retiredPostgresAccess.shared_superuser_assignment_exists === false;
  addCheck(
    'retired_postgres_temporary_access_removed',
    retiredPostgresAccessRemoved,
    retiredPostgresAccessRemoved
      ? 'temporary-account table, switch, manager reference and shared assignment are absent'
      : JSON.stringify(retiredPostgresAccess),
  );
  addCheck(
    'legacy_shared_certificate_registry_removed',
    !actualTables.has('revoked_client_certificates'),
    actualTables.has('revoked_client_certificates')
      ? 'legacy shared revocation table still exists'
      : 'only separated certificate registries are present',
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

  const generatedUuidDefaultResult = await database.query(
    `SELECT column_default
       FROM information_schema.columns
      WHERE table_schema = 'public'
        AND table_name = 'user_resource_access_policies'
        AND column_name = 'id'`,
  );
  const userPolicyUuidDefault =
    generatedUuidDefaultResult.rows[0]?.column_default ?? '';
  addCheck(
    'user_access_policy_uuid_default',
    /gen_random_uuid\(\)/i.test(userPolicyUuidDefault),
    /gen_random_uuid\(\)/i.test(userPolicyUuidDefault)
      ? 'database generates policy UUID values'
      : 'user_resource_access_policies.id has no UUID default',
  );

  const sensitiveColumnResult = await database.query(
    `SELECT table_name, column_name
       FROM information_schema.columns
      WHERE table_schema = 'public'
        AND column_name ~* '(password|secret|token|private.?key|credential)'
        AND column_name <> 'credential_reference_id'
        AND column_name NOT LIKE '%\_hash' ESCAPE '\\'
        AND NOT (
          (
            table_name = 'token_enrollment_requests'
            AND column_name IN (
              'enrollment_secret_attempts',
              'enrollment_secret_expires_at',
              'enrollment_secret_consumed_at'
            )
          )
          OR (
            table_name = 'software_certificate_enrollments'
            AND column_name = 'enrollment_secret_consumed_at'
          )
        )
        AND NOT (
          table_name IN (
            'token_enrollment_requests',
            'token_setup_challenges',
            'hardware_token_action_requests'
          )
          AND column_name = 'token_id'
        )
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
      WHERE status NOT IN ('PENDING', 'AWAITING_APPROVAL', 'ALLOWED', 'DENIED', 'ISSUED', 'ACTIVE', 'CLOSED', 'ERROR')`,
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
        AND request.session_id IS NOT NULL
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
             AND event_type.code IN ('OPA_DENY', 'ACCESS_APPROVAL_REJECTED')
        )`,
  );
  addCheck(
    'denied_requests_have_audit',
    incompleteDeniedResult.rows[0].count === 0,
    `${incompleteDeniedResult.rows[0].count} incomplete rows`,
  );

  const invalidRevocationResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM demo_client_certificate_revocations
      WHERE (active = true AND restored_at IS NOT NULL)
         OR (active = false AND restored_at IS NULL)`,
  );
  addCheck(
    'valid_demo_certificate_revocations',
    invalidRevocationResult.rows[0].count === 0,
    `${invalidRevocationResult.rows[0].count} invalid rows`,
  );

  const mixedCertificateRegistryResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM demo_client_certificate_revocations AS demo
       JOIN hardware_tokens AS token
         ON token.certificate_serial = demo.serial_number`,
  );
  addCheck(
    'separate_demo_and_hardware_certificate_registries',
    mixedCertificateRegistryResult.rows[0].count === 0,
    `${mixedCertificateRegistryResult.rows[0].count} overlapping serial numbers`,
  );

  const supersededActiveEnrollmentResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM token_enrollment_requests AS request
      WHERE request.status IN ('FIRST_USE_PENDING', 'ACTIVE')
        AND request.certificate_serial IS NOT NULL
        AND request.certificate_serial <> ''
        AND NOT EXISTS (
          SELECT 1
            FROM hardware_tokens AS token
           WHERE token.certificate_serial = request.certificate_serial
             AND token.status IN ('FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED')
        )`,
  );
  addCheck(
    'active_token_enrollments_match_current_binding',
    supersededActiveEnrollmentResult.rows[0].count === 0,
    `${supersededActiveEnrollmentResult.rows[0].count} superseded enrollment rows still active`,
  );

  const invalidResourceResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM resources resource
       LEFT JOIN credential_references reference
         ON reference.id = resource.credential_reference_id
      WHERE resource.active = true
        AND (
          resource.allowed_action <> 'open_session'
          OR reference.id IS NULL
          OR reference.active = false
          OR resource.connector_type NOT IN ('http_basic', 'demo_cookie_proxy', 'grafana_basic_proxy', 'form_cookie_proxy', 'postgres_broker')
          OR resource.connector_profile_code IS NULL
          OR jsonb_typeof(resource.connector_config) <> 'object'
          OR NOT (
            (resource.connector_type = 'http_basic' AND resource.connector_profile_code = 'http-basic-static-v1')
            OR (resource.connector_type = 'demo_cookie_proxy' AND resource.connector_profile_code = 'generic-json-cookie-v1')
            OR (resource.connector_type = 'grafana_basic_proxy' AND resource.connector_profile_code = 'grafana-v1')
            OR (resource.connector_type = 'form_cookie_proxy' AND resource.connector_profile_code = 'generic-json-cookie-v1')
            OR (resource.connector_type = 'postgres_broker' AND resource.connector_profile_code = 'postgres-v1')
          )
          OR resource.target_url IS NULL
          OR resource.target_url = ''
          OR reference.connector_type IS DISTINCT FROM resource.connector_type
          OR reference.target_url IS DISTINCT FROM resource.target_url
          OR resource.session_ttl_seconds < 0
          OR resource.session_ttl_seconds > 86400
          OR resource.session_ttl_seconds BETWEEN 1 AND 59
          OR jsonb_typeof(resource.access_allowed_cidrs) <> 'array'
          OR jsonb_array_length(resource.access_allowed_cidrs) = 0
          OR resource.access_timezone = ''
          OR resource.access_start_hour NOT BETWEEN 0 AND 23
          OR resource.access_end_hour NOT BETWEEN 1 AND 24
          OR resource.access_start_hour = resource.access_end_hour
          OR jsonb_typeof(resource.access_allowed_weekdays) <> 'array'
          OR jsonb_array_length(resource.access_allowed_weekdays) = 0
          OR EXISTS (
            SELECT 1
              FROM jsonb_array_elements_text(resource.access_allowed_weekdays) AS weekday(value)
             WHERE weekday.value NOT IN ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')
          )
        )`,
  );
  addCheck(
    'valid_active_resources',
    invalidResourceResult.rows[0].count === 0,
    `${invalidResourceResult.rows[0].count} invalid rows`,
  );

  const auditTriggerResult = await database.query(
    `SELECT tgname
       FROM pg_trigger
      WHERE tgrelid = 'audit_logs'::regclass
        AND NOT tgisinternal
        AND tgname IN (
          'trg_audit_logs_hash_chain',
          'trg_audit_logs_no_update',
          'trg_audit_logs_no_delete',
          'trg_audit_logs_no_truncate'
        )`,
  );
  addCheck(
    'audit_logs_append_only_triggers',
    auditTriggerResult.rows.length === 4,
    `${auditTriggerResult.rows.length}/4 audit protection triggers found`,
  );

  const auditChainResult = await database.query(
    `WITH ordered AS (
       SELECT log.*,
              lag(entry_hash) OVER (ORDER BY id) AS expected_previous_hash,
              row_number() OVER (ORDER BY id) AS chain_position
         FROM audit_logs log
     )
     SELECT count(*)::integer AS count
       FROM ordered
      WHERE entry_hash IS DISTINCT FROM CASE hash_schema_version
              WHEN 1 THEN audit_log_calculate_hash(
              previous_hash,
              id,
              created_at,
              correlation_id,
              event_type_id,
              source_id,
              result_id,
              severity_id,
              action_id,
              object_type_id,
              actor_username,
              actor_role,
              actor_groups,
              object_name,
              ip_address,
              message
              )
              WHEN 2 THEN audit_log_calculate_hash_v2(
                previous_hash,
                id,
                created_at,
                correlation_id,
                session_id,
                event_type_id,
                source_id,
                result_id,
                severity_id,
                action_id,
                object_type_id,
                actor_username,
                actor_role,
                actor_groups,
                object_name,
                ip_address,
                message
              )
              WHEN 3 THEN audit_log_calculate_hash_v3(
                previous_hash,
                id,
                created_at,
                correlation_id,
                session_id,
                event_type_id,
                source_id,
                result_id,
                severity_id,
                action_id,
                object_type_id,
                actor_username,
                actor_role,
                actor_groups,
                object_name,
                ip_address,
                message,
                target_operation,
                target_status,
                duration_ms,
                rows_affected
              )
            END
         OR (chain_position = 1 AND previous_hash IS NOT NULL)
         OR (chain_position > 1 AND previous_hash IS DISTINCT FROM expected_previous_hash)`,
  );
  addCheck(
    'audit_logs_hash_chain',
    auditChainResult.rows[0].count === 0,
    `${auditChainResult.rows[0].count} invalid chain rows`,
  );

  const sessionAuditLinkResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM audit_logs log
       JOIN audit_event_types event_type
         ON event_type.id = log.event_type_id
       LEFT JOIN access_requests request
         ON request.correlation_id = log.correlation_id
      WHERE log.hash_schema_version >= 2
        AND event_type.code IN (
          'SESSION_OPENED', 'SESSION_ACTIVITY', 'SESSION_CLOSED',
          'SESSION_EXPIRED', 'RESOURCE_DISABLED_SESSION_CLOSED'
        )
        AND (
          log.session_id IS NULL
          OR request.session_id IS DISTINCT FROM log.session_id
        )`,
  );
  addCheck(
    'audit_session_links',
    sessionAuditLinkResult.rows[0].count === 0,
    `${sessionAuditLinkResult.rows[0].count} invalid session links`,
  );

  const invalidRotationResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM credential_rotation_jobs
      WHERE status NOT IN ('RUNNING', 'SUCCEEDED', 'FAILED', 'RECOVERY_REQUIRED', 'MANUAL_RECOVERY_REQUIRED', 'RECOVERED')
         OR credential_reference_id IS NULL
         OR recovery_attempts < 0
         OR (recovery_context IS NOT NULL AND jsonb_typeof(recovery_context) <> 'array')`,
  );
  addCheck(
    'valid_credential_rotation_jobs',
    invalidRotationResult.rows[0].count === 0,
    `${invalidRotationResult.rows[0].count} invalid rows`,
  );

  const staleRecoveryResult = await database.query(
    `SELECT count(*)::integer AS count
       FROM credential_rotation_jobs
      WHERE status = 'RECOVERY_REQUIRED'
        AND started_at < now() - interval '24 hours'`,
  );
  addCheck(
    'no_stale_rotation_recovery_required',
    staleRecoveryResult.rows[0].count === 0,
    `${staleRecoveryResult.rows[0].count} stale rows`,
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
        const authority = `${url.hostname.toLowerCase()}:${url.port || '5432'}`;
        return url.protocol !== 'postgresql:' || !allowedTargets.has(authority);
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
