BEGIN;

CREATE TABLE IF NOT EXISTS trusted_device_enrollments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id uuid UNIQUE NOT NULL,
  device_name varchar(128) NOT NULL,
  status varchar(32) NOT NULL,
  validity_days integer NOT NULL CHECK (validity_days BETWEEN 1 AND 825),
  requested_by varchar(128) NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  ticket_secret_hash varchar(128) NOT NULL,
  ticket_consumed_at timestamptz,
  run_secret_hash varchar(128),
  claimed_ip varchar(64),
  completed_at timestamptz,
  failure_message varchar(500),
  CONSTRAINT chk_trusted_device_enrollment_status CHECK (
    status IN ('READY', 'CERTIFICATE_ISSUED', 'COMPLETED', 'FAILED', 'EXPIRED')
  )
);

CREATE INDEX IF NOT EXISTS idx_trusted_device_enrollments_status_expiry
  ON trusted_device_enrollments(status, expires_at);

INSERT INTO audit_event_types (code, name)
VALUES (
  'TRUSTED_DEVICE_ENROLLMENT_TICKET_ISSUED',
  'Выдан билет регистрации доверенного рабочего места'
)
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
