BEGIN;

ALTER TABLE resources
  ADD COLUMN IF NOT EXISTS access_allowed_cidrs jsonb NOT NULL
    DEFAULT '["0.0.0.0/0", "::/0"]'::jsonb,
  ADD COLUMN IF NOT EXISTS access_timezone varchar(128) NOT NULL
    DEFAULT 'Europe/Moscow',
  ADD COLUMN IF NOT EXISTS access_start_hour integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS access_end_hour integer NOT NULL DEFAULT 24,
  ADD COLUMN IF NOT EXISTS access_allowed_weekdays jsonb NOT NULL
    DEFAULT '["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]'::jsonb;

UPDATE resources
SET access_allowed_cidrs = '["127.0.0.0/8", "::1/128", "192.168.56.0/24"]'::jsonb,
    access_timezone = 'Europe/Moscow',
    access_start_hour = 8,
    access_end_hour = 23,
    access_allowed_weekdays = '["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]'::jsonb
WHERE connector_type IN ('grafana_basic_proxy', 'postgres_broker');

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'chk_resources_access_cidrs_array'
  ) THEN
    ALTER TABLE resources
      ADD CONSTRAINT chk_resources_access_cidrs_array
      CHECK (jsonb_typeof(access_allowed_cidrs) = 'array' AND jsonb_array_length(access_allowed_cidrs) > 0);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'chk_resources_access_weekdays_array'
  ) THEN
    ALTER TABLE resources
      ADD CONSTRAINT chk_resources_access_weekdays_array
      CHECK (jsonb_typeof(access_allowed_weekdays) = 'array' AND jsonb_array_length(access_allowed_weekdays) > 0);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'chk_resources_access_start_hour'
  ) THEN
    ALTER TABLE resources
      ADD CONSTRAINT chk_resources_access_start_hour
      CHECK (access_start_hour BETWEEN 0 AND 23);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'chk_resources_access_end_hour'
  ) THEN
    ALTER TABLE resources
      ADD CONSTRAINT chk_resources_access_end_hour
      CHECK (access_end_hour BETWEEN 1 AND 24);
  END IF;
END
$$;

COMMIT;
