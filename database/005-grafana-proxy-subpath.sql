BEGIN;

UPDATE resources
SET target_url = 'http://192.168.56.11:3000/grafana/',
    updated_at = now()
WHERE code = 'grafana';

COMMIT;
