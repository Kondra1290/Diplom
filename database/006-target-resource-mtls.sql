BEGIN;

UPDATE resources
SET target_url = CASE code
      WHEN 'test-app' THEN 'https://192.168.56.11:8443/test-app/'
      WHEN 'admin-panel' THEN 'https://192.168.56.11:8443/admin-panel/'
      WHEN 'grafana' THEN 'https://192.168.56.11:8443/grafana/'
      ELSE target_url
    END,
    updated_at = now()
WHERE code IN ('test-app', 'admin-panel', 'grafana');

UPDATE resources
SET active = false,
    updated_at = now()
WHERE active = true
  AND (target_url IS NULL OR target_url !~ '^https://');

COMMIT;
