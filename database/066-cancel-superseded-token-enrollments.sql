BEGIN;

-- hardware_tokens stores the only current binding of a physical device.
-- Older enrollment rows are audit history and must not continue to look like
-- live token bindings after a re-enrollment or test rebind.
UPDATE token_enrollment_requests AS request
   SET status = 'CANCELLED',
       completed_at = COALESCE(request.completed_at, now()),
       failure_code = 'TOKEN_CERTIFICATE_SUPERSEDED',
       failure_message = 'Сертификат заменён текущей привязкой физического токена'
 WHERE request.status IN ('FIRST_USE_PENDING', 'ACTIVE')
   AND request.certificate_serial IS NOT NULL
   AND request.certificate_serial <> ''
   AND NOT EXISTS (
     SELECT 1
       FROM hardware_tokens AS token
      WHERE token.certificate_serial = request.certificate_serial
        AND token.status IN ('FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED')
   );

COMMIT;
