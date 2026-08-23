BEGIN;

ALTER TABLE audit_logs
  ADD COLUMN IF NOT EXISTS target_operation varchar(255),
  ADD COLUMN IF NOT EXISTS target_status integer,
  ADD COLUMN IF NOT EXISTS duration_ms integer,
  ADD COLUMN IF NOT EXISTS rows_affected integer;

ALTER TABLE audit_logs
  DROP CONSTRAINT IF EXISTS chk_audit_logs_target_status,
  DROP CONSTRAINT IF EXISTS chk_audit_logs_duration_ms,
  DROP CONSTRAINT IF EXISTS chk_audit_logs_rows_affected,
  DROP CONSTRAINT IF EXISTS chk_audit_logs_hash_schema_version;

ALTER TABLE audit_logs
  ADD CONSTRAINT chk_audit_logs_target_status
    CHECK (target_status IS NULL OR target_status BETWEEN 100 AND 599),
  ADD CONSTRAINT chk_audit_logs_duration_ms
    CHECK (duration_ms IS NULL OR duration_ms >= 0),
  ADD CONSTRAINT chk_audit_logs_rows_affected
    CHECK (rows_affected IS NULL OR rows_affected >= 0),
  ADD CONSTRAINT chk_audit_logs_hash_schema_version
    CHECK (hash_schema_version IN (1, 2, 3));

ALTER TABLE audit_logs
  ALTER COLUMN hash_schema_version SET DEFAULT 3;

CREATE OR REPLACE FUNCTION audit_log_calculate_hash_v3(
  p_previous_hash bytea,
  p_id bigint,
  p_created_at timestamptz,
  p_correlation_id uuid,
  p_session_id uuid,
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
  p_message text,
  p_target_operation varchar,
  p_target_status integer,
  p_duration_ms integer,
  p_rows_affected integer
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
        coalesce(p_session_id::text, ''),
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
        coalesce(p_message, ''),
        coalesce(p_target_operation, ''),
        coalesce(p_target_status::text, ''),
        coalesce(p_duration_ms::text, ''),
        coalesce(p_rows_affected::text, '')
      ),
      'UTF8'
    ),
    'sha256'
  );
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_hash_chain ON audit_logs;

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

  NEW.hash_schema_version := 3;
  NEW.entry_hash := audit_log_calculate_hash_v3(
    NEW.previous_hash,
    NEW.id,
    NEW.created_at,
    NEW.correlation_id,
    NEW.session_id,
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
    NEW.message,
    NEW.target_operation,
    NEW.target_status,
    NEW.duration_ms,
    NEW.rows_affected
  );

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_logs_hash_chain
BEFORE INSERT ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION audit_logs_hash_chain_before_insert();

COMMIT;
