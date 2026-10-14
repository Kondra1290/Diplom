BEGIN;

CREATE TABLE IF NOT EXISTS trusted_devices (
  id uuid PRIMARY KEY,
  name varchar(128) NOT NULL,
  platform varchar(32) NOT NULL,
  assurance_level varchar(32) NOT NULL,
  status varchar(32) NOT NULL DEFAULT 'PENDING_PROOF',
  public_key_fingerprint varchar(128) UNIQUE NOT NULL,
  certificate_serial varchar(256) UNIQUE NOT NULL,
  certificate_fingerprint varchar(128) UNIQUE NOT NULL,
  certificate_not_after timestamptz NOT NULL,
  certificate_pem text NOT NULL,
  certificate_chain_pem text NOT NULL,
  proof_challenge_hash varchar(128),
  proof_expires_at timestamptz,
  registered_by varchar(128) NOT NULL,
  registered_at timestamptz NOT NULL DEFAULT now(),
  activated_at timestamptz,
  last_seen_at timestamptz,
  suspended_at timestamptz,
  revoked_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT chk_trusted_device_platform CHECK (
    platform IN ('WINDOWS', 'LINUX', 'MACOS', 'OTHER')
  ),
  CONSTRAINT chk_trusted_device_assurance CHECK (
    assurance_level IN ('SOFTWARE', 'TPM_DECLARED', 'TPM_ATTESTED')
  ),
  CONSTRAINT chk_trusted_device_status CHECK (
    status IN ('PENDING_PROOF', 'ACTIVE', 'SUSPENDED', 'REVOKED')
  )
);

CREATE INDEX IF NOT EXISTS idx_trusted_devices_status
  ON trusted_devices(status, registered_at DESC);

INSERT INTO audit_event_types (code, name)
VALUES
  ('DEVICE_CERTIFICATE_ISSUED', 'Выпущен сертификат доверенного устройства'),
  ('TRUSTED_DEVICE_ACTIVATED', 'Доверенное устройство активировано')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

INSERT INTO audit_actions (code, name)
VALUES ('manage_trusted_device', 'Управление доверенным устройством')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

INSERT INTO audit_object_types (code, name)
VALUES ('TRUSTED_DEVICE', 'Доверенное устройство')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
