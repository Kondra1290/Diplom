BEGIN;

ALTER TABLE trusted_devices
  ADD COLUMN IF NOT EXISTS deleted_at timestamptz;

ALTER TABLE trusted_devices
  DROP CONSTRAINT IF EXISTS chk_trusted_device_status;

ALTER TABLE trusted_devices
  ADD CONSTRAINT chk_trusted_device_status CHECK (
    status IN ('PENDING_PROOF', 'ACTIVE', 'SUSPENDED', 'REVOKED', 'DELETED')
  );

CREATE TABLE IF NOT EXISTS trusted_device_deletion_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id uuid NOT NULL REFERENCES trusted_devices(id) ON DELETE RESTRICT,
  status varchar(16) NOT NULL DEFAULT 'PENDING',
  requested_by varchar(128) NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_by varchar(128),
  decided_at timestamptz,
  decision_comment varchar(1000),
  CONSTRAINT chk_trusted_device_deletion_request_status CHECK (
    status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_trusted_device_deletion_request_pending
  ON trusted_device_deletion_requests(device_id)
  WHERE status = 'PENDING';

CREATE INDEX IF NOT EXISTS idx_trusted_device_deletion_requests_requested_at
  ON trusted_device_deletion_requests(requested_at DESC);

INSERT INTO audit_event_types (code, name)
VALUES
  ('TRUSTED_DEVICE_DELETION_REQUESTED', 'Запрошено удаление доверенного рабочего места'),
  ('TRUSTED_DEVICE_DELETION_CANCELLED', 'Заявка удаления доверенного рабочего места отменена'),
  ('TRUSTED_DEVICE_DELETION_APPROVED', 'Удаление доверенного рабочего места согласовано'),
  ('TRUSTED_DEVICE_DELETION_REJECTED', 'Удаление доверенного рабочего места отклонено')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
