BEGIN;

CREATE TABLE token_setup_challenges (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_id uuid NOT NULL REFERENCES hardware_tokens(id) ON DELETE CASCADE,
  challenge_hash varchar(128) NOT NULL,
  expires_at timestamptz NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  consumed_at timestamptz,
  requested_ip varchar(64),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT chk_token_setup_challenge_attempts CHECK (attempts BETWEEN 0 AND 5)
);

CREATE INDEX idx_token_setup_challenges_token_active
  ON token_setup_challenges (token_id, consumed_at, expires_at);

CREATE INDEX idx_token_setup_challenges_ip_created
  ON token_setup_challenges (requested_ip, created_at);

COMMIT;
