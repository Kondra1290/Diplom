BEGIN;

-- A physical token keeps a single current binding in hardware_tokens. Every
-- other certificate ever issued for that token must remain unusable after a
-- test rebind, rollback, replacement, or failed enrollment.
INSERT INTO hardware_token_certificate_quarantine (
  certificate_serial,
  enrollment_request_id,
  owner_username
)
SELECT DISTINCT ON (request.certificate_serial)
  request.certificate_serial,
  request.id,
  request.username
FROM token_enrollment_requests AS request
WHERE request.certificate_serial IS NOT NULL
  AND request.certificate_serial <> ''
  AND NOT EXISTS (
    SELECT 1
    FROM hardware_tokens AS token
    WHERE token.certificate_serial = request.certificate_serial
  )
ORDER BY request.certificate_serial, request.requested_at DESC, request.id DESC
ON CONFLICT (certificate_serial) DO NOTHING;

COMMIT;
