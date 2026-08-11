BEGIN;

ALTER TABLE revoked_client_certificates
  ALTER COLUMN reason DROP NOT NULL;

UPDATE revoked_client_certificates
SET reason = NULL;

COMMIT;
