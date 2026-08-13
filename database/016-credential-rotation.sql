BEGIN;

CREATE TABLE IF NOT EXISTS credential_rotation_jobs (
  id uuid PRIMARY KEY,
  resource_id integer NOT NULL REFERENCES resources(id),
  resource_code varchar(128) NOT NULL,
  actor_username varchar(255) NOT NULL,
  status varchar(32) NOT NULL,
  previous_vault_version integer,
  new_vault_version integer,
  error_code varchar(64),
  message varchar(500),
  resource_was_active boolean NOT NULL,
  started_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  CONSTRAINT chk_credential_rotation_status CHECK (
    status IN ('RUNNING', 'SUCCEEDED', 'FAILED', 'RECOVERY_REQUIRED')
  )
);

CREATE INDEX IF NOT EXISTS idx_credential_rotation_resource_started
  ON credential_rotation_jobs(resource_code, started_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_credential_rotation_running_resource
  ON credential_rotation_jobs(resource_id)
  WHERE status = 'RUNNING';

COMMIT;
