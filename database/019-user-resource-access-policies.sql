BEGIN;

CREATE TABLE IF NOT EXISTS user_resource_access_policies (
  id uuid PRIMARY KEY,
  username varchar(64) NOT NULL,
  resource_code varchar(128) NOT NULL REFERENCES resources(code) ON DELETE CASCADE,
  allowed_cidrs jsonb NOT NULL,
  timezone varchar(128) NOT NULL,
  start_hour integer NOT NULL,
  end_hour integer NOT NULL,
  allowed_weekdays jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_user_resource_access_policy UNIQUE (username, resource_code),
  CONSTRAINT chk_user_resource_policy_cidrs CHECK (
    jsonb_typeof(allowed_cidrs) = 'array' AND jsonb_array_length(allowed_cidrs) > 0
  ),
  CONSTRAINT chk_user_resource_policy_weekdays CHECK (
    jsonb_typeof(allowed_weekdays) = 'array' AND jsonb_array_length(allowed_weekdays) > 0
  ),
  CONSTRAINT chk_user_resource_policy_start_hour CHECK (start_hour BETWEEN 0 AND 23),
  CONSTRAINT chk_user_resource_policy_end_hour CHECK (end_hour BETWEEN 1 AND 24),
  CONSTRAINT chk_user_resource_policy_window CHECK (start_hour <> end_hour)
);

CREATE INDEX IF NOT EXISTS idx_user_resource_access_policies_username
  ON user_resource_access_policies(username);

COMMIT;
