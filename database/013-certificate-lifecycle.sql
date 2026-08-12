BEGIN;

ALTER TABLE revoked_client_certificates
  ADD COLUMN IF NOT EXISTS lifecycle_status varchar(32);

UPDATE revoked_client_certificates
SET lifecycle_status = CASE
  WHEN active = true THEN 'REVOKED'
  ELSE 'RESTORED'
END
WHERE lifecycle_status IS NULL;

ALTER TABLE revoked_client_certificates
  ALTER COLUMN lifecycle_status SET DEFAULT 'REVOKED',
  ALTER COLUMN lifecycle_status SET NOT NULL;

ALTER TABLE revoked_client_certificates
  DROP CONSTRAINT IF EXISTS chk_revoked_client_certificates_lifecycle_status;

ALTER TABLE revoked_client_certificates
  ADD CONSTRAINT chk_revoked_client_certificates_lifecycle_status
  CHECK (lifecycle_status IN ('REVOKED', 'SUSPENDED', 'RESTORED'));

COMMIT;
