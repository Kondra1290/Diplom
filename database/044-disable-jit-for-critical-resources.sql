BEGIN;

-- Privileged resources use their explicitly registered target credential.
-- A JIT role must never inherit an administrative or superuser role.
UPDATE resources
   SET dynamic_accounts = false,
       updated_at = now()
 WHERE critical_resource = true
   AND dynamic_accounts = true;

ALTER TABLE resources
  DROP CONSTRAINT IF EXISTS chk_resources_critical_resource_no_jit;

ALTER TABLE resources
  ADD CONSTRAINT chk_resources_critical_resource_no_jit CHECK (
    NOT (critical_resource = true AND dynamic_accounts = true)
  );

COMMIT;
