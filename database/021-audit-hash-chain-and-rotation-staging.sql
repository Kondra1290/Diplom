BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

ALTER TABLE credential_rotation_jobs
  ADD COLUMN IF NOT EXISTS recovery_context jsonb;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM pg_constraint
     WHERE conname = 'chk_credential_rotation_recovery_context'
       AND conrelid = 'credential_rotation_jobs'::regclass
  ) THEN
    ALTER TABLE credential_rotation_jobs
      ADD CONSTRAINT chk_credential_rotation_recovery_context CHECK (
        recovery_context IS NULL OR jsonb_typeof(recovery_context) = 'array'
      );
  END IF;
END
$$;

ALTER TABLE audit_logs
  ADD COLUMN IF NOT EXISTS previous_hash bytea,
  ADD COLUMN IF NOT EXISTS entry_hash bytea;

DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs;
DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs;
DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON audit_logs;
DROP TRIGGER IF EXISTS trg_audit_logs_hash_chain ON audit_logs;

CREATE OR REPLACE FUNCTION audit_log_calculate_hash(
  p_previous_hash bytea,
  p_id bigint,
  p_created_at timestamptz,
  p_correlation_id uuid,
  p_event_type_id integer,
  p_source_id integer,
  p_result_id integer,
  p_severity_id integer,
  p_action_id integer,
  p_object_type_id integer,
  p_actor_username varchar,
  p_actor_role varchar,
  p_actor_groups text,
  p_object_name varchar,
  p_ip_address varchar,
  p_message text
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $$
  SELECT digest(
    convert_to(
      concat_ws(
        chr(31),
        coalesce(encode(p_previous_hash, 'hex'), ''),
        p_id::text,
        to_char(p_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
        p_correlation_id::text,
        p_event_type_id::text,
        p_source_id::text,
        p_result_id::text,
        p_severity_id::text,
        p_action_id::text,
        p_object_type_id::text,
        coalesce(p_actor_username, ''),
        coalesce(p_actor_role, ''),
        coalesce(p_actor_groups, ''),
        coalesce(p_object_name, ''),
        coalesce(p_ip_address, ''),
        coalesce(p_message, '')
      ),
      'UTF8'
    ),
    'sha256'
  );
$$;

DO $$
DECLARE
  audit_row audit_logs%ROWTYPE;
  chain_hash bytea := NULL;
BEGIN
  FOR audit_row IN SELECT * FROM audit_logs ORDER BY id LOOP
    UPDATE audit_logs
       SET previous_hash = chain_hash,
           entry_hash = audit_log_calculate_hash(
             chain_hash,
             audit_row.id,
             audit_row.created_at,
             audit_row.correlation_id,
             audit_row.event_type_id,
             audit_row.source_id,
             audit_row.result_id,
             audit_row.severity_id,
             audit_row.action_id,
             audit_row.object_type_id,
             audit_row.actor_username,
             audit_row.actor_role,
             audit_row.actor_groups,
             audit_row.object_name,
             audit_row.ip_address,
             audit_row.message
           )
     WHERE id = audit_row.id
     RETURNING entry_hash INTO chain_hash;
  END LOOP;
END
$$;

ALTER TABLE audit_logs
  ALTER COLUMN entry_hash SET NOT NULL;

CREATE OR REPLACE FUNCTION audit_logs_hash_chain_before_insert()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('password-manager-audit-chain'));

  SELECT entry_hash
    INTO NEW.previous_hash
    FROM audit_logs
   ORDER BY id DESC
   LIMIT 1;

  NEW.entry_hash := audit_log_calculate_hash(
    NEW.previous_hash,
    NEW.id,
    NEW.created_at,
    NEW.correlation_id,
    NEW.event_type_id,
    NEW.source_id,
    NEW.result_id,
    NEW.severity_id,
    NEW.action_id,
    NEW.object_type_id,
    NEW.actor_username,
    NEW.actor_role,
    NEW.actor_groups,
    NEW.object_name,
    NEW.ip_address,
    NEW.message
  );

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_logs_hash_chain
BEFORE INSERT ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION audit_logs_hash_chain_before_insert();

CREATE TRIGGER trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION audit_logs_append_only_guard();

CREATE TRIGGER trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION audit_logs_append_only_guard();

CREATE TRIGGER trg_audit_logs_no_truncate
BEFORE TRUNCATE ON audit_logs
FOR EACH STATEMENT
EXECUTE FUNCTION audit_logs_append_only_guard();

COMMIT;
