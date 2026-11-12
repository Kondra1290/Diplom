BEGIN;

ALTER TABLE software_certificate_enrollments
  ADD COLUMN IF NOT EXISTS decided_by varchar(128),
  ADD COLUMN IF NOT EXISTS decided_at timestamptz,
  ADD COLUMN IF NOT EXISTS decision_comment varchar(1000);

UPDATE software_certificate_enrollments
SET status = 'FAILED',
    completed_at = COALESCE(completed_at, now()),
    failure_message = 'Установка прекращена при включении обязательного согласования выпуска'
WHERE status IN ('READY', 'CLAIMED', 'CERTIFICATE_ISSUED');

ALTER TABLE software_certificate_enrollments
  DROP CONSTRAINT IF EXISTS chk_software_certificate_enrollment_status;

ALTER TABLE software_certificate_enrollments
  ADD CONSTRAINT chk_software_certificate_enrollment_status CHECK (
    status IN (
      'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'CANCELLED',
      'READY', 'CLAIMED', 'CERTIFICATE_ISSUED',
      'COMPLETED', 'FAILED', 'EXPIRED'
    )
  );

DROP INDEX IF EXISTS uq_software_certificate_enrollment_open_user;

CREATE UNIQUE INDEX uq_software_certificate_enrollment_open_user
  ON software_certificate_enrollments(username)
  WHERE status IN (
    'PENDING_APPROVAL', 'APPROVED', 'READY', 'CLAIMED', 'CERTIFICATE_ISSUED'
  );

INSERT INTO audit_event_types (code, name)
VALUES
  ('SOFTWARE_CERTIFICATE_ENROLLMENT_APPROVED', 'Выпуск программного сертификата согласован'),
  ('SOFTWARE_CERTIFICATE_ENROLLMENT_REJECTED', 'Выпуск программного сертификата отклонён'),
  ('SOFTWARE_CERTIFICATE_INSTALLER_ISSUED', 'Выдан одноразовый установщик программного сертификата')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
