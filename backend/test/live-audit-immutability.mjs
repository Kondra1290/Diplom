import pg from 'pg';

import { createPostgresClientConfig } from '../scripts/postgres-client-config.mjs';

process.loadEnvFile('.env');

function requireSetting(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Required environment setting is missing: ${name}`);
  return value;
}

const { Client } = pg;
const database = new Client(createPostgresClientConfig());

await database.connect();

try {
  const latest = await database.query(
    'SELECT id FROM audit_logs ORDER BY id DESC LIMIT 1',
  );

  if (latest.rows.length === 0) {
    throw new Error('Audit immutability test requires at least one audit row');
  }

  let updateBlocked = false;
  await database.query('BEGIN');

  try {
    await database.query('UPDATE audit_logs SET message = message WHERE id = $1', [
      latest.rows[0].id,
    ]);
  } catch (error) {
    updateBlocked =
      error?.code === 'P0001' && String(error.message).includes('append-only');
  } finally {
    await database.query('ROLLBACK');
  }

  if (!updateBlocked) {
    throw new Error('Audit UPDATE was not blocked by the database');
  }

  const chain = await database.query(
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
                previous_hash, id, created_at, correlation_id, event_type_id,
                source_id, result_id, severity_id, action_id, object_type_id,
                actor_username, actor_role, actor_groups, object_name, ip_address,
                message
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
            END
         OR (chain_position = 1 AND previous_hash IS NOT NULL)
         OR (chain_position > 1 AND previous_hash IS DISTINCT FROM expected_previous_hash)`,
  );

  if (chain.rows[0].count !== 0) {
    throw new Error(`Audit hash chain contains ${chain.rows[0].count} invalid row(s)`);
  }

  console.log(
    JSON.stringify(
      {
        updateBlocked: true,
        hashChain: 'complete',
      },
      null,
      2,
    ),
  );
} finally {
  await database.end();
}
