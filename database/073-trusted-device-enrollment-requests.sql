BEGIN;

CREATE TABLE IF NOT EXISTS trusted_device_enrollment_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_name varchar(128) NOT NULL,
  platform varchar(32) NOT NULL,
  validity_days integer NOT NULL CHECK (validity_days BETWEEN 1 AND 825),
  justification varchar(1000) NOT NULL,
  inventory_number varchar(128),
  status varchar(32) NOT NULL DEFAULT 'PENDING',
  requested_by varchar(128) NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_by varchar(128),
  decided_at timestamptz,
  decision_comment varchar(1000),
  enrollment_id uuid UNIQUE REFERENCES trusted_device_enrollments(id) ON DELETE RESTRICT,
  package_issued_at timestamptz,
  package_sha256 varchar(64),
  completed_at timestamptz,
  failure_message varchar(500),
  CONSTRAINT chk_trusted_device_enrollment_request_platform CHECK (
    platform IN ('WINDOWS', 'LINUX', 'MACOS', 'OTHER')
  ),
  CONSTRAINT chk_trusted_device_enrollment_request_status CHECK (
    status IN (
      'PENDING', 'APPROVED', 'REJECTED', 'CANCELLED',
      'PACKAGE_ISSUED', 'COMPLETED', 'EXPIRED', 'FAILED'
    )
  )
);

CREATE INDEX IF NOT EXISTS idx_trusted_device_enrollment_requests_requested_at
  ON trusted_device_enrollment_requests(requested_at DESC);

CREATE INDEX IF NOT EXISTS idx_trusted_device_enrollment_requests_status
  ON trusted_device_enrollment_requests(status, requested_at DESC);

ALTER TABLE trusted_device_enrollments
  ADD COLUMN IF NOT EXISTS report_secret_hash varchar(128);

INSERT INTO audit_event_types (code, name)
VALUES
  ('TRUSTED_DEVICE_ENROLLMENT_REQUESTED', 'Запрошено добавление доверенного рабочего места'),
  ('TRUSTED_DEVICE_ENROLLMENT_REQUEST_CANCELLED', 'Заявка добавления доверенного рабочего места отменена'),
  ('TRUSTED_DEVICE_ENROLLMENT_REQUEST_APPROVED', 'Добавление доверенного рабочего места согласовано'),
  ('TRUSTED_DEVICE_ENROLLMENT_REQUEST_REJECTED', 'Добавление доверенного рабочего места отклонено'),
  ('TRUSTED_DEVICE_ENROLLMENT_PACKAGE_ISSUED', 'Выдан автономный пакет регистрации доверенного рабочего места'),
  ('TRUSTED_DEVICE_ENROLLMENT_COMPLETED', 'Автоматическая регистрация доверенного рабочего места завершена'),
  ('TRUSTED_DEVICE_ENROLLMENT_FAILED', 'Автоматическая регистрация доверенного рабочего места завершилась ошибкой')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
