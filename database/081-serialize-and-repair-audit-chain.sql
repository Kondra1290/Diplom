BEGIN;

-- Earlier versions obtained the advisory lock in a BEFORE INSERT trigger,
-- after the bigserial default had already allocated an id. Concurrent inserts
-- could therefore commit in a different order from their ids and fork the
-- logical chain. Keep a durable maintenance record, repair the existing order,
-- and allocate all future ids only after obtaining the chain lock.
LOCK TABLE audit_logs IN ACCESS EXCLUSIVE MODE;

CREATE TABLE IF NOT EXISTS audit_chain_repairs (
  id bigserial PRIMARY KEY,
  repaired_at timestamptz NOT NULL DEFAULT now(),
  migration_version varchar(64) NOT NULL,
  reason text NOT NULL,
  rows_rehashed bigint NOT NULL,
  previous_head_id bigint,
  previous_head_hash bytea,
  repaired_head_id bigint,
  repaired_head_hash bytea,
  CONSTRAINT uq_audit_chain_repairs_migration UNIQUE (migration_version)
);

DROP TRIGGER IF EXISTS trg_audit_logs_hash_chain ON audit_logs;
DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs;
DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs;
DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON audit_logs;

DO $$
DECLARE
  audit_row audit_logs%ROWTYPE;
  chain_hash bytea := NULL;
  repaired_hash bytea;
  sequence_name text := pg_get_serial_sequence('audit_logs', 'id');
  maximum_id bigint;
  previous_head_id bigint;
  previous_head_hash bytea;
  repaired_head_id bigint;
  repaired_head_hash bytea;
  repaired_rows bigint := 0;
BEGIN
  IF sequence_name IS NULL THEN
    RAISE EXCEPTION 'The audit_logs id sequence is not available';
  END IF;

  SELECT id, entry_hash
    INTO previous_head_id, previous_head_hash
    FROM audit_logs
   ORDER BY id DESC
   LIMIT 1;

  FOR audit_row IN SELECT * FROM audit_logs ORDER BY id LOOP
    repaired_hash := CASE audit_row.hash_schema_version
      WHEN 1 THEN audit_log_calculate_hash(
        chain_hash, audit_row.id, audit_row.created_at,
        audit_row.correlation_id, audit_row.event_type_id,
        audit_row.source_id, audit_row.result_id, audit_row.severity_id,
        audit_row.action_id, audit_row.object_type_id,
        audit_row.actor_username, audit_row.actor_role,
        audit_row.actor_groups, audit_row.object_name,
        audit_row.ip_address, audit_row.message
      )
      WHEN 2 THEN audit_log_calculate_hash_v2(
        chain_hash, audit_row.id, audit_row.created_at,
        audit_row.correlation_id, audit_row.session_id,
        audit_row.event_type_id, audit_row.source_id,
        audit_row.result_id, audit_row.severity_id,
        audit_row.action_id, audit_row.object_type_id,
        audit_row.actor_username, audit_row.actor_role,
        audit_row.actor_groups, audit_row.object_name,
        audit_row.ip_address, audit_row.message
      )
      WHEN 3 THEN audit_log_calculate_hash_v3(
        chain_hash, audit_row.id, audit_row.created_at,
        audit_row.correlation_id, audit_row.session_id,
        audit_row.event_type_id, audit_row.source_id,
        audit_row.result_id, audit_row.severity_id,
        audit_row.action_id, audit_row.object_type_id,
        audit_row.actor_username, audit_row.actor_role,
        audit_row.actor_groups, audit_row.object_name,
        audit_row.ip_address, audit_row.message,
        audit_row.target_operation, audit_row.target_status,
        audit_row.duration_ms, audit_row.rows_affected
      )
      ELSE NULL
    END;

    IF repaired_hash IS NULL THEN
      RAISE EXCEPTION 'Unsupported audit hash schema version: %',
        audit_row.hash_schema_version;
    END IF;

    UPDATE audit_logs
       SET previous_hash = chain_hash,
           entry_hash = repaired_hash
     WHERE id = audit_row.id;

    chain_hash := repaired_hash;
    repaired_rows := repaired_rows + 1;
  END LOOP;

  SELECT max(id) INTO maximum_id FROM audit_logs;
  IF maximum_id IS NULL THEN
    PERFORM setval(sequence_name, 1, false);
  ELSE
    PERFORM setval(sequence_name, maximum_id, true);
  END IF;

  SELECT id, entry_hash
    INTO repaired_head_id, repaired_head_hash
    FROM audit_logs
   ORDER BY id DESC
   LIMIT 1;

  INSERT INTO audit_chain_repairs (
    migration_version,
    reason,
    rows_rehashed,
    previous_head_id,
    previous_head_hash,
    repaired_head_id,
    repaired_head_hash
  ) VALUES (
    '081-serialize-and-repair-audit-chain',
    'Repaired ordering after concurrent inserts allocated ids before the chain lock',
    repaired_rows,
    previous_head_id,
    previous_head_hash,
    repaired_head_id,
    repaired_head_hash
  )
  ON CONFLICT (migration_version) DO NOTHING;
END
$$;

ALTER TABLE audit_logs ALTER COLUMN id DROP DEFAULT;

CREATE OR REPLACE FUNCTION audit_logs_hash_chain_before_insert()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  sequence_name text := pg_get_serial_sequence('audit_logs', 'id');
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('password-manager-audit-chain'));

  IF sequence_name IS NULL THEN
    RAISE EXCEPTION 'The audit_logs id sequence is not available';
  END IF;

  -- Assigning the id inside the same lock that protects previous_hash makes
  -- ORDER BY id identical to the serialized chain order.
  NEW.id := nextval(sequence_name);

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

CREATE OR REPLACE FUNCTION audit_chain_repairs_append_only_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_chain_repairs is append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_chain_repairs_no_update ON audit_chain_repairs;
CREATE TRIGGER trg_audit_chain_repairs_no_update
BEFORE UPDATE ON audit_chain_repairs
FOR EACH ROW
EXECUTE FUNCTION audit_chain_repairs_append_only_guard();

DROP TRIGGER IF EXISTS trg_audit_chain_repairs_no_delete ON audit_chain_repairs;
CREATE TRIGGER trg_audit_chain_repairs_no_delete
BEFORE DELETE ON audit_chain_repairs
FOR EACH ROW
EXECUTE FUNCTION audit_chain_repairs_append_only_guard();

DROP TRIGGER IF EXISTS trg_audit_chain_repairs_no_truncate ON audit_chain_repairs;
CREATE TRIGGER trg_audit_chain_repairs_no_truncate
BEFORE TRUNCATE ON audit_chain_repairs
FOR EACH STATEMENT
EXECUTE FUNCTION audit_chain_repairs_append_only_guard();

COMMIT;
