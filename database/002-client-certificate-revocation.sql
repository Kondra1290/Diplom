BEGIN;

CREATE TABLE IF NOT EXISTS revoked_client_certificates (
  serial_number varchar(128) PRIMARY KEY,
  common_name varchar(128),
  reason text NOT NULL,
  active boolean NOT NULL DEFAULT true,
  revoked_at timestamptz NOT NULL DEFAULT now(),
  restored_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_revoked_client_certificates_active
  ON revoked_client_certificates (active)
  WHERE active = true;

COMMIT;
