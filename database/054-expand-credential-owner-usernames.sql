BEGIN;

ALTER TABLE credential_references
  DROP CONSTRAINT IF EXISTS chk_credential_references_owner_username;

ALTER TABLE credential_references
  ADD CONSTRAINT chk_credential_references_owner_username CHECK (
    owner_username IS NULL
    OR owner_username ~ '^[a-z0-9][a-z0-9._-]{0,63}$'
  );

UPDATE credential_references
SET owner_username = substring(
      vault_path FROM '^postgres-demo/managed/([a-z0-9][a-z0-9._-]{0,63})$'
    ),
    updated_at = now()
WHERE owner_username IS NULL
  AND vault_path ~ '^postgres-demo/managed/[a-z0-9][a-z0-9._-]{0,63}$';

COMMIT;
