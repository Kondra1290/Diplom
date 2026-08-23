BEGIN;

ALTER TABLE credential_rotation_jobs
  ADD COLUMN IF NOT EXISTS last_recovery_attempt_at timestamptz,
  ADD COLUMN IF NOT EXISTS recovery_attempts integer NOT NULL DEFAULT 0;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
      FROM pg_constraint
     WHERE conname = 'chk_credential_rotation_status'
       AND conrelid = 'credential_rotation_jobs'::regclass
  ) THEN
    ALTER TABLE credential_rotation_jobs
      DROP CONSTRAINT chk_credential_rotation_status;
  END IF;

  ALTER TABLE credential_rotation_jobs
    ADD CONSTRAINT chk_credential_rotation_status CHECK (
      status IN ('RUNNING', 'SUCCEEDED', 'FAILED', 'RECOVERY_REQUIRED', 'RECOVERED')
    );
END
$$;

CREATE OR REPLACE FUNCTION audit_logs_append_only_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION audit_logs_append_only_guard();

DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION audit_logs_append_only_guard();

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_truncate
BEFORE TRUNCATE ON audit_logs
FOR EACH STATEMENT
EXECUTE FUNCTION audit_logs_append_only_guard();

COMMIT;
