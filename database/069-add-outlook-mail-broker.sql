BEGIN;

ALTER TABLE credential_references
  DROP CONSTRAINT IF EXISTS chk_credential_references_connector_type;

ALTER TABLE credential_references
  ADD CONSTRAINT chk_credential_references_connector_type CHECK (
    connector_type IS NULL OR connector_type IN (
      'http_basic',
      'demo_cookie_proxy',
      'grafana_basic_proxy',
      'form_cookie_proxy',
      'postgres_broker',
      'ssh_broker',
      'mail_broker'
    )
  );

ALTER TABLE resources
  DROP CONSTRAINT IF EXISTS chk_resources_connector_profile;

ALTER TABLE resources
  ADD CONSTRAINT chk_resources_connector_profile CHECK (
    (connector_type = 'http_basic' AND connector_profile_code = 'http-basic-static-v1') OR
    (connector_type = 'demo_cookie_proxy' AND connector_profile_code = 'generic-json-cookie-v1') OR
    (connector_type = 'grafana_basic_proxy' AND connector_profile_code = 'grafana-v1') OR
    (connector_type = 'form_cookie_proxy' AND connector_profile_code = 'generic-json-cookie-v1') OR
    (connector_type = 'postgres_broker' AND connector_profile_code = 'postgres-v1') OR
    (connector_type = 'ssh_broker' AND connector_profile_code = 'ssh-v1') OR
    (connector_type = 'mail_broker' AND connector_profile_code = 'outlook-mail-v1')
  );

COMMIT;
