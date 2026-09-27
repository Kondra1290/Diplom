BEGIN;

ALTER TABLE jit_account_leases
  DROP CONSTRAINT IF EXISTS jit_account_leases_target_username_key;

CREATE UNIQUE INDEX IF NOT EXISTS uq_jit_account_leases_active_target
  ON jit_account_leases (target_username)
  WHERE status IN ('ACTIVE', 'ERROR');

COMMIT;
