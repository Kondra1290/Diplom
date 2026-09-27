BEGIN;

ALTER TABLE resources
  ADD COLUMN IF NOT EXISTS connector_profile_code varchar(64),
  ADD COLUMN IF NOT EXISTS connector_config jsonb NOT NULL DEFAULT '{}'::jsonb;

UPDATE resources
   SET connector_profile_code = CASE connector_type
     WHEN 'http_basic' THEN 'http-basic-static-v1'
     WHEN 'demo_cookie_proxy' THEN 'demo-json-cookie-v1'
     WHEN 'grafana_basic_proxy' THEN 'grafana-v1'
     WHEN 'postgres_broker' THEN 'postgres-v1'
     ELSE connector_profile_code
   END
 WHERE connector_profile_code IS NULL;

ALTER TABLE resources
  ALTER COLUMN connector_profile_code SET NOT NULL;

ALTER TABLE resources
  DROP CONSTRAINT IF EXISTS chk_resources_connector_profile,
  DROP CONSTRAINT IF EXISTS chk_resources_connector_config_object;

ALTER TABLE resources
  ADD CONSTRAINT chk_resources_connector_profile CHECK (
    (connector_type = 'http_basic' AND connector_profile_code = 'http-basic-static-v1') OR
    (connector_type = 'demo_cookie_proxy' AND connector_profile_code = 'demo-json-cookie-v1') OR
    (connector_type = 'grafana_basic_proxy' AND connector_profile_code = 'grafana-v1') OR
    (connector_type = 'form_cookie_proxy' AND connector_profile_code = 'generic-json-cookie-v1') OR
    (connector_type = 'postgres_broker' AND connector_profile_code = 'postgres-v1')
  ),
  ADD CONSTRAINT chk_resources_connector_config_object CHECK (
    jsonb_typeof(connector_config) = 'object'
  );

ALTER TABLE credential_references
  DROP CONSTRAINT IF EXISTS chk_credential_references_connector_type;

ALTER TABLE credential_references
  ADD CONSTRAINT chk_credential_references_connector_type CHECK (
    connector_type IS NULL OR connector_type IN (
      'http_basic',
      'demo_cookie_proxy',
      'grafana_basic_proxy',
      'form_cookie_proxy',
      'postgres_broker'
    )
  );

CREATE INDEX IF NOT EXISTS idx_resources_connector_profile_code
  ON resources(connector_profile_code)
  WHERE active = true;

COMMIT;
