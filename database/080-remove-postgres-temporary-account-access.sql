BEGIN;

-- PostgreSQL resources use only pre-created, user-owned credentials.
-- Remove the retired dynamic-account registry and configuration switch.
DROP TABLE IF EXISTS jit_account_leases;

DELETE FROM user_resource_access_policies
 WHERE resource_code = 'postgres-superuser-test';

UPDATE resources
   SET active = false,
       updated_at = now()
 WHERE code = 'postgres-superuser-test';

ALTER TABLE resources
  DROP CONSTRAINT IF EXISTS chk_resources_critical_resource_no_jit,
  DROP CONSTRAINT IF EXISTS chk_resources_dynamic_accounts_disabled,
  DROP COLUMN IF EXISTS dynamic_accounts;

-- Retire the former manager credential. Later migrations register personal
-- PostgreSQL credentials, so any legacy resource is rebound before deletion.
WITH retired_reference AS (
  SELECT id
    FROM credential_references
   WHERE vault_mount = 'secret'
     AND vault_path = 'postgres-demo/jit-manager'
), replacement AS (
  SELECT reference.id
    FROM credential_references AS reference
   WHERE reference.active = true
     AND reference.connector_type = 'postgres_broker'
     AND reference.owner_username IS NOT NULL
   ORDER BY reference.owner_username, reference.id
   LIMIT 1
)
UPDATE resources AS resource
   SET credential_reference_id = replacement.id,
       updated_at = now()
  FROM retired_reference,
       replacement
 WHERE resource.credential_reference_id = retired_reference.id;

DELETE FROM user_resource_access_policies AS policy
 USING credential_references AS reference
 WHERE policy.credential_reference_id = reference.id
   AND reference.vault_mount = 'secret'
   AND reference.vault_path = 'postgres-demo/jit-manager';

DELETE FROM credential_references AS reference
 WHERE reference.vault_mount = 'secret'
   AND reference.vault_path = 'postgres-demo/jit-manager'
   AND NOT EXISTS (
     SELECT 1
       FROM resources AS resource
      WHERE resource.credential_reference_id = reference.id
   );

-- Preserve catalog rows referenced by immutable historical audit entries.
DELETE FROM audit_event_types AS event_type
 WHERE event_type.code IN ('JIT_ACCOUNT_CREATED', 'JIT_ACCOUNT_REVOKED')
   AND NOT EXISTS (
     SELECT 1 FROM audit_logs AS audit_log
      WHERE audit_log.event_type_id = event_type.id
   );

DELETE FROM audit_actions AS action
 WHERE action.code = 'manage_jit_account'
   AND NOT EXISTS (
     SELECT 1 FROM audit_logs AS audit_log
      WHERE audit_log.action_id = action.id
   );

COMMIT;
