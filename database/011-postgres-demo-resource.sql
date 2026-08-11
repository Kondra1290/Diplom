BEGIN;

INSERT INTO resources (
  code,
  name,
  description,
  vault_mount,
  vault_path,
  allowed_action,
  connector_type,
  target_url,
  session_ttl_seconds,
  active
)
VALUES (
  'postgres-demo',
  'PostgreSQL: демонстрационная база данных',
  'Просмотр таблиц через брокерскую сессию. Petrov может читать и изменять данные, Ivanov — только читать.',
  'secret',
  'postgres-demo',
  'open_session',
  'postgres_broker',
  'postgresql://127.0.0.1:5432/protected_resource_demo',
  300,
  false
)
ON CONFLICT (code) DO UPDATE
SET name = EXCLUDED.name,
    description = EXCLUDED.description,
    vault_mount = EXCLUDED.vault_mount,
    vault_path = EXCLUDED.vault_path,
    allowed_action = EXCLUDED.allowed_action,
    connector_type = EXCLUDED.connector_type,
    target_url = EXCLUDED.target_url,
    session_ttl_seconds = EXCLUDED.session_ttl_seconds,
    active = false,
    updated_at = now();

COMMIT;
