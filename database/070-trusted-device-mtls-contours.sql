BEGIN;

CREATE TABLE IF NOT EXISTS trusted_device_auth_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id uuid NOT NULL REFERENCES trusted_devices(id),
  token_hash varchar(128) UNIQUE NOT NULL,
  device_certificate_serial varchar(256) NOT NULL,
  source_ip varchar(64),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  consumed_by_username varchar(128),
  consumed_by_certificate_serial varchar(256)
);

CREATE INDEX IF NOT EXISTS idx_trusted_device_auth_grants_expiry
  ON trusted_device_auth_grants(expires_at);

CREATE TABLE IF NOT EXISTS trusted_device_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id uuid NOT NULL REFERENCES trusted_devices(id),
  token_hash varchar(128) UNIQUE NOT NULL,
  username varchar(128) NOT NULL,
  user_certificate_serial varchar(256) NOT NULL,
  source_ip varchar(64),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_trusted_device_sessions_lookup
  ON trusted_device_sessions(username, user_certificate_serial, expires_at DESC);

INSERT INTO audit_event_types (code, name)
VALUES
  ('TRUSTED_DEVICE_GRANT_ISSUED', 'Доверенному устройству выдан одноразовый mTLS grant'),
  ('TRUSTED_DEVICE_AUTH_SUCCEEDED', 'Проверка доверенного рабочего места выполнена'),
  ('TRUSTED_DEVICE_AUTH_FAILED', 'Ошибка проверки доверенного рабочего места'),
  ('TRUSTED_DEVICE_ACCESS_DENIED', 'Доступ с неподтверждённого рабочего места запрещён')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

INSERT INTO audit_actions (code, name)
VALUES ('authenticate_device', 'Проверка доверенного рабочего места')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
