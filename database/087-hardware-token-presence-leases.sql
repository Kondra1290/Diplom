BEGIN;

ALTER TABLE trusted_device_sessions
  ADD COLUMN IF NOT EXISTS presence_required boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS presence_token_hash varchar(128),
  ADD COLUMN IF NOT EXISTS presence_last_confirmed_at timestamptz,
  ADD COLUMN IF NOT EXISTS presence_expires_at timestamptz;

CREATE UNIQUE INDEX IF NOT EXISTS uq_trusted_device_sessions_presence_token_hash
  ON trusted_device_sessions(presence_token_hash)
  WHERE presence_token_hash IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_trusted_device_sessions_presence_expiry
  ON trusted_device_sessions(presence_expires_at)
  WHERE presence_required = true AND revoked_at IS NULL;

INSERT INTO audit_event_types (code, name)
VALUES
  ('HARDWARE_TOKEN_PRESENCE_CONFIRMED', 'Присутствие аппаратного токена подтверждено'),
  ('HARDWARE_TOKEN_PRESENCE_EXPIRED', 'Сессия закрыта после извлечения аппаратного токена')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

INSERT INTO audit_actions (code, name)
VALUES ('verify_hardware_token_presence', 'Проверка присутствия аппаратного токена')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
