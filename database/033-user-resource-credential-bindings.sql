BEGIN;

ALTER TABLE user_resource_access_policies
  ADD COLUMN IF NOT EXISTS credential_reference_id uuid;

ALTER TABLE user_resource_access_policies
  DROP CONSTRAINT IF EXISTS fk_user_resource_access_credential_reference;

ALTER TABLE user_resource_access_policies
  ADD CONSTRAINT fk_user_resource_access_credential_reference
  FOREIGN KEY (credential_reference_id)
  REFERENCES credential_references(id)
  ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS idx_user_resource_access_credential_reference
  ON user_resource_access_policies(credential_reference_id)
  WHERE credential_reference_id IS NOT NULL;

-- Preserve the established demo behaviour while moving the source of
-- PostgreSQL privileges from an UI access level to a concrete DB account.
UPDATE user_resource_access_policies AS policy
SET credential_reference_id = reference.id,
    updated_at = now()
FROM credential_references AS reference
WHERE policy.resource_code = 'postgres-demo'
  AND policy.credential_reference_id IS NULL
  AND (
    (policy.username = 'petrov' AND reference.vault_mount = 'secret' AND reference.vault_path = 'postgres-demo/petrov')
    OR
    (policy.username = 'ivanov' AND reference.vault_mount = 'secret' AND reference.vault_path = 'postgres-demo/ivanov')
  );

COMMIT;
