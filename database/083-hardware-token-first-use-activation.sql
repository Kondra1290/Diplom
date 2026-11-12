BEGIN;

ALTER TABLE token_enrollment_requests
  ADD COLUMN IF NOT EXISTS activation_expires_at timestamptz;

UPDATE token_enrollment_requests
   SET activation_expires_at = decided_at + interval '3 minutes'
 WHERE status IN (
   'APPROVED',
   'READY_FOR_ENROLLMENT',
   'CSR_RECEIVED',
   'CERTIFICATE_ISSUED',
   'FIRST_USE_PENDING'
 )
   AND decided_at IS NOT NULL
   AND activation_expires_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_token_enrollment_activation_expiry
  ON token_enrollment_requests(activation_expires_at)
  WHERE status IN (
    'APPROVED',
    'READY_FOR_ENROLLMENT',
    'CSR_RECEIVED',
    'CERTIFICATE_ISSUED',
    'FIRST_USE_PENDING'
  );

-- Исторические REVOKED/UNBOUND/REPLACED записи не должны навсегда занимать
-- физический токен. Одновременно резервировать или использовать устройство
-- может только одна незавершённая либо действующая привязка.
DROP INDEX IF EXISTS uq_hardware_token_physical_device;
DROP INDEX IF EXISTS uq_hardware_token_active_device;

CREATE UNIQUE INDEX uq_hardware_token_active_device
  ON hardware_tokens(lower(manufacturer), device_serial)
  WHERE device_serial IS NOT NULL
    AND status IN ('FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED');

INSERT INTO audit_event_types (code, name)
VALUES (
  'TOKEN_ENROLLMENT_ACTIVATION_EXPIRED',
  'Истёк срок первого входа с аппаратным токеном'
)
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
