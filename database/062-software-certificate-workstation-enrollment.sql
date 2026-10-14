BEGIN;

CREATE TABLE IF NOT EXISTS software_certificate_enrollments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username varchar(64) NOT NULL,
  trusted_device_id uuid NOT NULL REFERENCES trusted_devices(id),
  status varchar(32) NOT NULL DEFAULT 'READY',
  requested_by varchar(128) NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  validity_days integer NOT NULL DEFAULT 365,
  enrollment_secret_hash varchar(128) NOT NULL,
  enrollment_secret_consumed_at timestamptz,
  run_secret_hash varchar(128),
  claimed_at timestamptz,
  claimed_ip varchar(64),
  device_challenge_hash varchar(128) NOT NULL,
  csr_pem text,
  certificate_pem text,
  certificate_chain_pem text,
  certificate_serial varchar(256),
  certificate_fingerprint varchar(128),
  certificate_not_after timestamptz,
  proof_challenge_hash varchar(128),
  proof_expires_at timestamptz,
  completed_at timestamptz,
  failure_message varchar(500),
  CONSTRAINT chk_software_certificate_enrollment_status CHECK (
    status IN ('READY', 'CLAIMED', 'CERTIFICATE_ISSUED', 'COMPLETED', 'FAILED', 'EXPIRED')
  ),
  CONSTRAINT chk_software_certificate_validity_days CHECK (
    validity_days BETWEEN 30 AND 825
  )
);

CREATE INDEX IF NOT EXISTS idx_software_certificate_enrollments_requested
  ON software_certificate_enrollments(requested_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_software_certificate_enrollment_open_user
  ON software_certificate_enrollments(username)
  WHERE status IN ('READY', 'CLAIMED', 'CERTIFICATE_ISSUED');

INSERT INTO audit_event_types (code, name)
VALUES
  ('SOFTWARE_CERTIFICATE_ENROLLMENT_CREATED', 'Подготовлена автоматизированная установка сертификата'),
  ('SOFTWARE_CERTIFICATE_ENROLLMENT_CLAIMED', 'Рабочее место подтвердило начало установки сертификата'),
  ('SOFTWARE_CERTIFICATE_ENROLLMENT_ISSUED', 'Сертификат выпущен для автоматизированной установки'),
  ('SOFTWARE_CERTIFICATE_ENROLLMENT_COMPLETED', 'Автоматизированная установка сертификата завершена'),
  ('SOFTWARE_CERTIFICATE_ENROLLMENT_FAILED', 'Автоматизированная установка сертификата завершилась ошибкой')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
