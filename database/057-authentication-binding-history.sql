BEGIN;

ALTER TABLE hardware_tokens
  ADD COLUMN IF NOT EXISTS last_suspended_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_restored_at timestamptz;

UPDATE hardware_tokens
   SET last_suspended_at = suspended_at
 WHERE last_suspended_at IS NULL
   AND suspended_at IS NOT NULL;

ALTER TABLE demo_client_certificate_revocations
  ADD COLUMN IF NOT EXISTS last_suspended_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_restored_at timestamptz,
  ADD COLUMN IF NOT EXISTS certificate_bound_at timestamptz,
  ADD COLUMN IF NOT EXISTS certificate_valid_to timestamptz;

UPDATE demo_client_certificate_revocations
   SET last_suspended_at = revoked_at
 WHERE last_suspended_at IS NULL
   AND lifecycle_status IN ('SUSPENDED', 'RESTORED');

UPDATE demo_client_certificate_revocations
   SET last_restored_at = restored_at
 WHERE last_restored_at IS NULL
   AND restored_at IS NOT NULL;

COMMIT;
