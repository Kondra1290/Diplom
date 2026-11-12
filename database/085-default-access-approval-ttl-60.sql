BEGIN;

ALTER TABLE resources
  ALTER COLUMN approval_ttl_seconds SET DEFAULT 60;

-- Keep the demonstration resource aligned with the 60-second approval test.
UPDATE resources
   SET approval_ttl_seconds = 60,
       updated_at = now()
 WHERE code = 'grafana'
   AND approval_ttl_seconds <> 60;

COMMIT;
