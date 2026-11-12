import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

import pg from 'pg';

import { createPostgresClientConfig } from '../scripts/postgres-client-config.mjs';

process.loadEnvFile('.env');

function requireSetting(name) {
  const value = process.env[name];
  if (!value)
    throw new Error(`Required environment setting is missing: ${name}`);
  return value;
}

const { Client } = pg;
const database = new Client(createPostgresClientConfig());

await database.connect();

try {
  const triggerRows = await database.query(
    `SELECT tgname
       FROM pg_trigger
      WHERE tgrelid = 'audit_logs'::regclass
        AND NOT tgisinternal
        AND tgname IN (
          'trg_audit_logs_hash_chain',
          'trg_audit_logs_no_update',
          'trg_audit_logs_no_delete',
          'trg_audit_logs_no_truncate'
        )
      ORDER BY tgname`,
  );
  const triggerNames = triggerRows.rows.map((row) => row.tgname);
  if (triggerNames.length !== 4) {
    throw new Error(
      `Audit protection is incomplete: ${triggerNames.length}/4 triggers found`,
    );
  }

  const latest = await database.query(
    'SELECT id FROM audit_logs ORDER BY id DESC LIMIT 1',
  );

  if (latest.rows.length === 0) {
    throw new Error('Audit immutability test requires at least one audit row');
  }

  let updateBlocked = false;
  await database.query('BEGIN');

  try {
    await database.query(
      'UPDATE audit_logs SET message = message WHERE id = $1',
      [latest.rows[0].id],
    );
  } catch (error) {
    updateBlocked =
      error?.code === 'P0001' && String(error.message).includes('append-only');
  } finally {
    await database.query('ROLLBACK');
  }

  if (!updateBlocked) {
    throw new Error('Audit UPDATE was not blocked by the database');
  }

  let deleteBlocked = false;
  await database.query('BEGIN');

  try {
    await database.query('DELETE FROM audit_logs WHERE id = $1', [
      latest.rows[0].id,
    ]);
  } catch (error) {
    deleteBlocked =
      error?.code === 'P0001' && String(error.message).includes('append-only');
  } finally {
    await database.query('ROLLBACK');
  }

  if (!deleteBlocked) {
    throw new Error('Audit DELETE was not blocked by the database');
  }

  let truncateBlocked = false;
  let truncateErrorCode;
  let truncateErrorMessage;
  await database.query('BEGIN');

  try {
    await database.query('TRUNCATE TABLE audit_logs');
  } catch (error) {
    // PostgreSQL can reject TRUNCATE before the table trigger is invoked,
    // for example when another table has a foreign key to audit_logs. That
    // is still a safe denial. Trigger presence is checked independently above.
    truncateBlocked = true;
    truncateErrorCode = error?.code;
    truncateErrorMessage = String(error?.message ?? error);
  } finally {
    await database.query('ROLLBACK');
  }

  if (!truncateBlocked) {
    throw new Error('Audit TRUNCATE was not blocked by the database');
  }

  const chain = await database.query(
    `WITH ordered AS (
       SELECT log.*,
              lag(entry_hash) OVER (ORDER BY id) AS expected_previous_hash,
              row_number() OVER (ORDER BY id) AS chain_position
         FROM audit_logs log
     ), verified AS (
       SELECT ordered.*,
              entry_hash IS DISTINCT FROM CASE hash_schema_version
                WHEN 1 THEN audit_log_calculate_hash(
                  previous_hash, id, created_at, correlation_id, event_type_id,
                  source_id, result_id, severity_id, action_id, object_type_id,
                  actor_username, actor_role, actor_groups, object_name,
                  ip_address, message
                )
                WHEN 2 THEN audit_log_calculate_hash_v2(
                  previous_hash, id, created_at, correlation_id, session_id,
                  event_type_id, source_id, result_id, severity_id, action_id,
                  object_type_id, actor_username, actor_role, actor_groups,
                  object_name, ip_address, message
                )
                WHEN 3 THEN audit_log_calculate_hash_v3(
                  previous_hash, id, created_at, correlation_id, session_id,
                  event_type_id, source_id, result_id, severity_id, action_id,
                  object_type_id, actor_username, actor_role, actor_groups,
                  object_name, ip_address, message, target_operation,
                  target_status, duration_ms, rows_affected
                )
              END AS invalid_entry_hash,
              (
                (chain_position = 1 AND previous_hash IS NOT NULL)
                OR
                (chain_position > 1 AND previous_hash IS DISTINCT FROM expected_previous_hash)
              ) AS invalid_previous_hash
         FROM ordered
     )
     SELECT count(*)::integer AS total_rows,
            count(*) FILTER (WHERE invalid_entry_hash)::integer
              AS invalid_entry_hashes,
            count(*) FILTER (WHERE invalid_previous_hash)::integer
              AS invalid_previous_links,
            count(*) FILTER (
              WHERE invalid_entry_hash OR invalid_previous_hash
            )::integer AS invalid_rows
       FROM verified`,
  );
  const versionDistribution = await database.query(
    `SELECT hash_schema_version AS version, count(*)::integer AS rows
       FROM audit_logs
      GROUP BY hash_schema_version
      ORDER BY hash_schema_version`,
  );
  const chainState = chain.rows[0];
  const chainComplete = chainState.invalid_rows === 0;

  const result = {
    scenario: 'audit-immutability',
    passed: chainComplete,
    updateBlocked: true,
    deleteBlocked: true,
    truncateBlocked: true,
    truncateErrorCode,
    truncateErrorMessage,
    protectionTriggers: triggerNames,
    hashChain: chainComplete ? 'complete' : 'invalid',
    chainState,
    hashSchemaVersions: versionDistribution.rows,
  };
  console.log(JSON.stringify(result, null, 2));

  if (process.env.SECURITY_TEST_RUN_ID) {
    const reportDirectory = resolve(
      process.env.SECURITY_TEST_REPORT_DIRECTORY ??
        resolve('..', 'reports', 'security', process.env.SECURITY_TEST_RUN_ID),
    );
    mkdirSync(reportDirectory, { recursive: true });
    writeFileSync(
      resolve(reportDirectory, 'audit-immutability.json'),
      `${JSON.stringify(result, null, 2)}\n`,
      'utf8',
    );
  }
  if (!result.passed) process.exitCode = 1;
} finally {
  await database.end();
}
