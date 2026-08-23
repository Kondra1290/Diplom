BEGIN;

ALTER TABLE credential_references
  ADD COLUMN IF NOT EXISTS connector_type varchar(64),
  ADD COLUMN IF NOT EXISTS target_url text;

WITH resource_profiles AS (
  SELECT DISTINCT ON (credential_reference_id)
    credential_reference_id,
    connector_type,
    target_url
  FROM resources
  WHERE credential_reference_id IS NOT NULL
    AND target_url IS NOT NULL
  ORDER BY credential_reference_id, updated_at DESC, id DESC
)
UPDATE credential_references AS reference
SET connector_type = profile.connector_type,
    target_url = profile.target_url,
    updated_at = now()
FROM resource_profiles AS profile
WHERE reference.id = profile.credential_reference_id
  AND (reference.connector_type IS NULL OR reference.target_url IS NULL);

ALTER TABLE credential_references
  DROP CONSTRAINT IF EXISTS chk_credential_references_connector_type;

ALTER TABLE credential_references
  ADD CONSTRAINT chk_credential_references_connector_type CHECK (
    connector_type IS NULL OR connector_type IN (
      'http_basic',
      'demo_cookie_proxy',
      'grafana_basic_proxy',
      'postgres_broker'
    )
  );

CREATE INDEX IF NOT EXISTS idx_credential_references_target_profile
  ON credential_references(connector_type, target_url)
  WHERE active = true;

COMMIT;
