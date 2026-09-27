BEGIN;

UPDATE resources AS resource
SET credential_reference_id = reference.id,
    updated_at = now()
FROM credential_references AS reference
WHERE resource.code = 'postgres-demo'
  AND reference.vault_mount = 'secret'
  AND reference.vault_path = 'postgres-demo/ivanov';

UPDATE credential_references AS reference
SET active = false,
    updated_at = now()
WHERE reference.vault_mount = 'secret'
  AND reference.vault_path = 'postgres-demo'
  AND NOT EXISTS (
    SELECT 1
    FROM resources AS resource
    WHERE resource.credential_reference_id = reference.id
  );

COMMIT;
