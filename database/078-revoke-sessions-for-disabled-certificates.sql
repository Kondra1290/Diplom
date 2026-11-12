BEGIN;

UPDATE trusted_device_sessions AS session
   SET revoked_at = now()
 WHERE session.revoked_at IS NULL
   AND session.expires_at > now()
   AND (
     EXISTS (
       SELECT 1
         FROM hardware_tokens AS token
        WHERE regexp_replace(upper(token.certificate_serial), '[^0-9A-F]', '', 'g') =
              regexp_replace(upper(session.user_certificate_serial), '[^0-9A-F]', '', 'g')
          AND token.status NOT IN ('FIRST_USE_PENDING', 'ACTIVE')
     )
     OR EXISTS (
       SELECT 1
         FROM demo_client_certificate_revocations AS certificate
        WHERE regexp_replace(upper(certificate.serial_number), '[^0-9A-F]', '', 'g') =
              regexp_replace(upper(session.user_certificate_serial), '[^0-9A-F]', '', 'g')
          AND certificate.active = true
          AND certificate.lifecycle_status IN ('SUSPENDED', 'REVOKED')
     )
   );

COMMIT;
