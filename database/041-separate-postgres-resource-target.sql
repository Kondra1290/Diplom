BEGIN;

UPDATE resources
   SET target_url = 'postgresql://192.168.56.11:5433/protected_resource_demo',
       updated_at = now()
 WHERE code IN ('postgres-demo', 'postgres-superuser-test')
   AND connector_type = 'postgres_broker';

UPDATE credential_references
   SET target_url = 'postgresql://192.168.56.11:5433/protected_resource_demo',
       updated_at = now()
 WHERE id IN (
   SELECT credential_reference_id
     FROM resources
    WHERE code IN ('postgres-demo', 'postgres-superuser-test')
      AND connector_type = 'postgres_broker'
 );

COMMIT;
