BEGIN;

ALTER TABLE resource_approval_policy_changes
  DROP CONSTRAINT IF EXISTS chk_resource_policy_change_status;

ALTER TABLE resource_approval_policy_changes
  ADD CONSTRAINT chk_resource_policy_change_status CHECK (
    status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')
  );

COMMIT;
