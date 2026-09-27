BEGIN;

INSERT INTO credential_references (
  id,
  label,
  vault_mount,
  vault_path,
  connector_type,
  target_url,
  active,
  account_type,
  dependency_mode,
  rotation_enabled,
  rotation_interval_seconds,
  verification_status,
  created_at,
  updated_at
)
SELECT
  gen_random_uuid(),
  source.label,
  'secret',
  source.vault_path,
  resource.connector_type,
  resource.target_url,
  true,
  'SERVICE_SIMPLE',
  'NONE',
  true,
  86400,
  'UNKNOWN',
  now(),
  now()
FROM resources AS resource
CROSS JOIN (
  VALUES
    ('PostgreSQL — редактор демонстрационной базы', 'postgres-demo/petrov'),
    ('PostgreSQL — только чтение демонстрационной базы', 'postgres-demo/ivanov')
) AS source(label, vault_path)
WHERE resource.code = 'postgres-demo'
ON CONFLICT (vault_mount, vault_path) DO UPDATE
SET connector_type = EXCLUDED.connector_type,
    target_url = EXCLUDED.target_url,
    active = true,
    updated_at = now();

UPDATE user_resource_access_policies AS policy
SET credential_reference_id = reference.id,
    updated_at = now()
FROM credential_references AS reference
WHERE policy.resource_code = 'postgres-demo'
  AND (
    (policy.username = 'petrov' AND reference.vault_mount = 'secret' AND reference.vault_path = 'postgres-demo/petrov')
    OR
    (policy.username = 'ivanov' AND reference.vault_mount = 'secret' AND reference.vault_path = 'postgres-demo/ivanov')
  );

COMMIT;
