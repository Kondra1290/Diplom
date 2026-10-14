BEGIN;

ALTER TABLE token_enrollment_requests
  ADD COLUMN IF NOT EXISTS test_rebind_source_snapshot jsonb;

COMMENT ON COLUMN token_enrollment_requests.test_rebind_source_snapshot IS
  'Snapshot of the physical token binding used to roll back an unfinished test rebind';

COMMIT;
