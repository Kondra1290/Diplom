BEGIN;

ALTER TABLE resources
  DROP CONSTRAINT IF EXISTS chk_resources_connector_profile;

UPDATE resources
   SET connector_profile_code = 'generic-json-cookie-v1',
       connector_config = jsonb_build_object(
         'loginPath', 'api/login',
         'verificationPath', 'api/me',
         'logoutPath', 'api/logout',
         'usernameField', 'username',
         'passwordField', 'password',
         'sessionCookieNames', jsonb_build_array('demo_session'),
         'allowedPathPrefixes', jsonb_build_array('/'),
         'allowedMethods', jsonb_build_array('GET', 'HEAD', 'POST')
       )
 WHERE connector_type = 'demo_cookie_proxy';

ALTER TABLE resources
  ADD CONSTRAINT chk_resources_connector_profile CHECK (
    (connector_type = 'http_basic' AND connector_profile_code = 'http-basic-static-v1') OR
    (connector_type = 'demo_cookie_proxy' AND connector_profile_code = 'generic-json-cookie-v1') OR
    (connector_type = 'grafana_basic_proxy' AND connector_profile_code = 'grafana-v1') OR
    (connector_type = 'form_cookie_proxy' AND connector_profile_code = 'generic-json-cookie-v1') OR
    (connector_type = 'postgres_broker' AND connector_profile_code = 'postgres-v1')
  );

COMMIT;
