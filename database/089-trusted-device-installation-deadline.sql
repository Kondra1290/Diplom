BEGIN;

ALTER TABLE trusted_device_enrollments
  DROP CONSTRAINT IF EXISTS chk_trusted_device_enrollment_status;

ALTER TABLE trusted_device_enrollments
  ADD CONSTRAINT chk_trusted_device_enrollment_status CHECK (
    status IN (
      'READY', 'CERTIFICATE_ISSUED', 'INSTALLATION_PENDING',
      'COMPLETED', 'FAILED', 'EXPIRED'
    )
  );

-- Older versions marked the technical enrollment complete before the local
-- agent had passed its health check. Keep those unfinished requests pending.
UPDATE trusted_device_enrollments enrollment
   SET status = 'INSTALLATION_PENDING',
       completed_at = NULL
  FROM trusted_device_enrollment_requests request
 WHERE request.enrollment_id = enrollment.id
   AND request.status = 'PACKAGE_ISSUED'
   AND enrollment.status = 'COMPLETED';

-- Approval is valid for exactly five minutes. An unfinished installation must
-- neither remain active nor appear in the trusted-workstation registry.
UPDATE trusted_devices device
   SET status = 'DELETED',
       revoked_at = COALESCE(device.revoked_at, now()),
       deleted_at = COALESCE(device.deleted_at, now()),
       proof_challenge_hash = NULL,
       proof_expires_at = NULL
 WHERE device.status IN ('PENDING_PROOF', 'ACTIVE')
   AND device.id IN (
     SELECT enrollment.device_id
       FROM trusted_device_enrollments enrollment
       JOIN trusted_device_enrollment_requests request
         ON request.enrollment_id = enrollment.id
      WHERE request.status IN ('APPROVED', 'PACKAGE_ISSUED', 'FAILED')
        AND request.decided_at + interval '5 minutes' <= now()
   );

UPDATE trusted_device_enrollments enrollment
   SET status = 'EXPIRED',
       completed_at = now(),
       failure_message = 'Пятиминутный срок регистрации после согласования истёк',
       run_secret_hash = NULL,
       report_secret_hash = NULL
  FROM trusted_device_enrollment_requests request
 WHERE request.enrollment_id = enrollment.id
   AND request.status IN ('APPROVED', 'PACKAGE_ISSUED', 'FAILED')
   AND request.decided_at + interval '5 minutes' <= now()
   AND enrollment.status IN (
     'READY', 'CERTIFICATE_ISSUED', 'INSTALLATION_PENDING',
     'COMPLETED', 'FAILED'
   );

UPDATE trusted_device_enrollment_requests
   SET status = 'EXPIRED',
       completed_at = now(),
       failure_message = 'Пятиминутный срок регистрации после согласования истёк'
 WHERE status IN ('APPROVED', 'PACKAGE_ISSUED', 'FAILED')
   AND decided_at + interval '5 minutes' <= now();

COMMIT;
