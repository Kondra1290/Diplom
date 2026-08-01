BEGIN;

ALTER TABLE resources
  ADD COLUMN IF NOT EXISTS connector_type varchar(64) NOT NULL DEFAULT 'http_basic',
  ADD COLUMN IF NOT EXISTS target_url text,
  ADD COLUMN IF NOT EXISTS session_ttl_seconds integer NOT NULL DEFAULT 300;

UPDATE resources
   SET allowed_action = 'open_session',
       connector_type = 'http_basic',
       target_url = CASE code
         WHEN 'test-app' THEN 'http://192.168.56.11:8080/test-app/'
         WHEN 'admin-panel' THEN 'http://192.168.56.11:8080/admin-panel/'
         ELSE target_url
       END,
       session_ttl_seconds = 300
 WHERE code IN ('test-app', 'admin-panel');

UPDATE resources
   SET active = false
 WHERE active = true
   AND (target_url IS NULL OR target_url = '');

COMMIT;
