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
  'grafana',
  'Grafana',
  'Интерактивные панели мониторинга через брокерскую сессию без раскрытия учётных данных',
  'secret',
  'grafana',
  'open_session',
  'grafana_basic_proxy',
  'http://192.168.56.11:3000/',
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
