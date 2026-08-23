BEGIN;

ALTER TABLE credential_rotation_jobs
  ADD COLUMN IF NOT EXISTS credential_reference_id uuid;

UPDATE credential_rotation_jobs job
   SET credential_reference_id = resource.credential_reference_id
  FROM resources resource
 WHERE job.resource_id = resource.id
   AND job.credential_reference_id IS NULL;

ALTER TABLE credential_rotation_jobs
  ALTER COLUMN credential_reference_id SET NOT NULL;

ALTER TABLE credential_rotation_jobs
  DROP CONSTRAINT IF EXISTS fk_credential_rotation_jobs_reference;

ALTER TABLE credential_rotation_jobs
  ADD CONSTRAINT fk_credential_rotation_jobs_reference
  FOREIGN KEY (credential_reference_id)
  REFERENCES credential_references(id);

DROP INDEX IF EXISTS uq_credential_rotation_running_resource;

CREATE UNIQUE INDEX IF NOT EXISTS uq_credential_rotation_unresolved_account
  ON credential_rotation_jobs (credential_reference_id)
  WHERE status IN ('RUNNING', 'RECOVERY_REQUIRED', 'MANUAL_RECOVERY_REQUIRED');

ALTER TABLE credential_rotation_jobs
  DROP CONSTRAINT IF EXISTS chk_credential_rotation_status;

ALTER TABLE credential_rotation_jobs
  ADD CONSTRAINT chk_credential_rotation_status CHECK (
    status IN (
      'RUNNING', 'SUCCEEDED', 'FAILED', 'RECOVERY_REQUIRED',
      'MANUAL_RECOVERY_REQUIRED', 'RECOVERED'
    )
  );

COMMIT;
