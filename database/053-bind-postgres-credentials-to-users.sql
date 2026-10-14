BEGIN;

ALTER TABLE credential_references
  ADD COLUMN IF NOT EXISTS owner_username varchar(64);

ALTER TABLE credential_references
  DROP CONSTRAINT IF EXISTS chk_credential_references_owner_username;

ALTER TABLE credential_references
  ADD CONSTRAINT chk_credential_references_owner_username CHECK (
    owner_username IS NULL OR owner_username ~ '^[a-z0-9]+$'
  );

UPDATE credential_references
SET owner_username = CASE vault_path
      WHEN 'postgres-demo/petrov' THEN 'petrov'
      WHEN 'postgres-demo/ivanov' THEN 'ivanov'
      ELSE substring(vault_path FROM '^postgres-demo/managed/([a-z0-9]+)$')
    END,
    label = CASE vault_path
      WHEN 'postgres-demo/petrov' THEN 'PostgreSQL — учётная запись petrov'
      WHEN 'postgres-demo/ivanov' THEN 'PostgreSQL — учётная запись ivanov'
      ELSE label
    END,
    updated_at = now()
WHERE vault_path IN ('postgres-demo/petrov', 'postgres-demo/ivanov')
   OR vault_path ~ '^postgres-demo/managed/[a-z0-9]+$';

CREATE INDEX IF NOT EXISTS idx_credential_references_owner_username
  ON credential_references(owner_username)
  WHERE owner_username IS NOT NULL;

UPDATE user_resource_access_policies AS policy
SET credential_reference_id = reference.id,
    updated_at = now()
FROM credential_references AS reference
WHERE policy.resource_code = 'postgres-demo'
  AND reference.owner_username = policy.username
  AND reference.active = true
  AND reference.connector_type = 'postgres_broker';

COMMIT;
