BEGIN;

UPDATE resources
   SET target_url = 'postgresql://192.168.56.11:5432/protected_resource_demo',
       active = false,
       updated_at = now()
 WHERE code IN ('postgres-demo', 'postgres-superuser-test')
   AND connector_type = 'postgres_broker';

COMMIT;
