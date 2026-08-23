BEGIN;

INSERT INTO audit_event_types (code, name)
VALUES
  ('MANAGED_ACCOUNT_LIFECYCLE_UPDATED', 'Обновлён жизненный цикл управляемой учётной записи'),
  ('MANAGED_ACCOUNT_VERIFIED', 'Управляемая учётная запись проверена'),
  ('MANAGED_ACCOUNT_OUT_OF_SYNC', 'Управляемая учётная запись рассинхронизирована')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

INSERT INTO audit_actions (code, name)
VALUES
  ('update_managed_account_lifecycle', 'Настройка жизненного цикла учётной записи'),
  ('verify_managed_account', 'Проверка управляемой учётной записи')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

ALTER TABLE credential_references
  ADD COLUMN IF NOT EXISTS account_type varchar(32) NOT NULL DEFAULT 'INTERACTIVE_ADMIN',
  ADD COLUMN IF NOT EXISTS dependency_mode varchar(32) NOT NULL DEFAULT 'NONE',
  ADD COLUMN IF NOT EXISTS rotation_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS rotation_interval_seconds integer NOT NULL DEFAULT 86400,
  ADD COLUMN IF NOT EXISTS last_rotation_at timestamptz,
  ADD COLUMN IF NOT EXISTS next_rotation_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_verified_at timestamptz,
  ADD COLUMN IF NOT EXISTS verification_status varchar(32) NOT NULL DEFAULT 'UNKNOWN',
  ADD COLUMN IF NOT EXISTS verification_error varchar(500);

ALTER TABLE credential_references
  DROP CONSTRAINT IF EXISTS chk_credential_references_account_type,
  DROP CONSTRAINT IF EXISTS chk_credential_references_dependency_mode,
  DROP CONSTRAINT IF EXISTS chk_credential_references_rotation_interval,
  DROP CONSTRAINT IF EXISTS chk_credential_references_verification_status;

ALTER TABLE credential_references
  ADD CONSTRAINT chk_credential_references_account_type CHECK (
    account_type IN ('INTERACTIVE_ADMIN', 'SERVICE_SIMPLE', 'SERVICE_DEPENDENT', 'EMERGENCY')
  ),
  ADD CONSTRAINT chk_credential_references_dependency_mode CHECK (
    dependency_mode IN ('NONE', 'REGISTERED', 'UNKNOWN')
  ),
  ADD CONSTRAINT chk_credential_references_rotation_interval CHECK (
    rotation_interval_seconds BETWEEN 3600 AND 31536000
  ),
  ADD CONSTRAINT chk_credential_references_verification_status CHECK (
    verification_status IN ('UNKNOWN', 'OK', 'FAILED', 'OUT_OF_SYNC')
  );

UPDATE credential_references cr
   SET account_type = 'EMERGENCY',
       rotation_enabled = false,
       next_rotation_at = NULL
 WHERE EXISTS (
   SELECT 1 FROM resources r
    WHERE r.credential_reference_id = cr.id
      AND r.code IN ('grafana-admin-test', 'postgres-superuser-test')
 );

UPDATE credential_references cr
   SET account_type = 'SERVICE_SIMPLE',
       rotation_enabled = true,
       next_rotation_at = COALESCE(next_rotation_at, now() + make_interval(secs => rotation_interval_seconds))
 WHERE account_type <> 'EMERGENCY'
   AND EXISTS (
     SELECT 1 FROM resources r
      WHERE r.credential_reference_id = cr.id
        AND r.connector_type IN ('demo_cookie_proxy', 'grafana_basic_proxy', 'postgres_broker')
   );

CREATE TABLE IF NOT EXISTS managed_account_dependencies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  credential_reference_id uuid NOT NULL REFERENCES credential_references(id) ON DELETE CASCADE,
  dependency_type varchar(64) NOT NULL,
  target varchar(512) NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  last_verified_at timestamptz,
  verification_status varchar(32) NOT NULL DEFAULT 'UNKNOWN',
  verification_error varchar(500),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_managed_account_dependency UNIQUE (credential_reference_id, dependency_type, target),
  CONSTRAINT chk_managed_account_dependency_status CHECK (
    verification_status IN ('UNKNOWN', 'OK', 'FAILED')
  )
);

CREATE INDEX IF NOT EXISTS idx_managed_account_dependencies_reference
  ON managed_account_dependencies (credential_reference_id);

ALTER TABLE credential_rotation_jobs
  ADD COLUMN IF NOT EXISTS phase varchar(32) NOT NULL DEFAULT 'PREPARE';

ALTER TABLE credential_rotation_jobs
  DROP CONSTRAINT IF EXISTS chk_credential_rotation_jobs_phase;

ALTER TABLE credential_rotation_jobs
  ADD CONSTRAINT chk_credential_rotation_jobs_phase CHECK (
    phase IN (
      'PREPARE', 'TARGET_CHANGED', 'VERIFIED', 'VAULT_COMMITTED',
      'SUCCESS', 'ROLLED_BACK', 'OUT_OF_SYNC'
    )
  );

UPDATE credential_rotation_jobs
   SET phase = CASE status
     WHEN 'SUCCEEDED' THEN 'SUCCESS'
     WHEN 'RECOVERED' THEN 'SUCCESS'
     WHEN 'FAILED' THEN 'ROLLED_BACK'
     WHEN 'RECOVERY_REQUIRED' THEN 'OUT_OF_SYNC'
     ELSE 'PREPARE'
   END;

ALTER TABLE access_requests
  ADD COLUMN IF NOT EXISTS session_id uuid,
  ADD COLUMN IF NOT EXISTS certificate_serial varchar(128),
  ADD COLUMN IF NOT EXISTS managed_account_id uuid REFERENCES credential_references(id),
  ADD COLUMN IF NOT EXISTS connector_type varchar(64),
  ADD COLUMN IF NOT EXISTS session_opened_at timestamptz,
  ADD COLUMN IF NOT EXISTS session_closed_at timestamptz,
  ADD COLUMN IF NOT EXISTS termination_reason varchar(32),
  ADD COLUMN IF NOT EXISTS activity_count integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS error_count integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_activity_at timestamptz;

CREATE UNIQUE INDEX IF NOT EXISTS uq_access_requests_session_id
  ON access_requests (session_id) WHERE session_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_access_requests_managed_account
  ON access_requests (managed_account_id, requested_at DESC);

COMMIT;
