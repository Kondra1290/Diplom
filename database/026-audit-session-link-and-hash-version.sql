BEGIN;

ALTER TABLE audit_logs
  ADD COLUMN IF NOT EXISTS session_id uuid,
  ADD COLUMN IF NOT EXISTS hash_schema_version smallint NOT NULL DEFAULT 1;

ALTER TABLE audit_logs
  ALTER COLUMN hash_schema_version SET DEFAULT 2;

ALTER TABLE audit_logs
  DROP CONSTRAINT IF EXISTS chk_audit_logs_hash_schema_version;

ALTER TABLE audit_logs
  ADD CONSTRAINT chk_audit_logs_hash_schema_version
  CHECK (hash_schema_version IN (1, 2));

CREATE INDEX IF NOT EXISTS idx_audit_logs_session_id
  ON audit_logs (session_id) WHERE session_id IS NOT NULL;

DROP TRIGGER IF EXISTS trg_audit_logs_hash_chain ON audit_logs;

CREATE OR REPLACE FUNCTION audit_log_calculate_hash_v2(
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
        coalesce(p_message, '')
      ),
      'UTF8'
    ),
    'sha256'
  );
$$;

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

  NEW.hash_schema_version := 2;
  NEW.entry_hash := audit_log_calculate_hash_v2(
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
    NEW.message
  );

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_logs_hash_chain
BEFORE INSERT ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION audit_logs_hash_chain_before_insert();

COMMIT;
