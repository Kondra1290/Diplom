BEGIN;

ALTER TABLE enrollment_station_requests
  RENAME COLUMN bootstrap_token_hash TO bootstrap_code_hash;

COMMIT;
