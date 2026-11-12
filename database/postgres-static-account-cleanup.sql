\set ON_ERROR_STOP on

\connect protected_resource_demo

DO $cleanup$
DECLARE
  role_record record;
BEGIN
  FOR role_record IN
    SELECT rolname
      FROM pg_roles
     WHERE rolname LIKE 'pm\_jit\_%' ESCAPE '\'
  LOOP
    PERFORM pg_terminate_backend(pid)
      FROM pg_stat_activity
     WHERE usename = role_record.rolname
       AND pid <> pg_backend_pid();
    EXECUTE format('DROP OWNED BY %I', role_record.rolname);
    EXECUTE format('DROP ROLE %I', role_record.rolname);
  END LOOP;
END;
$cleanup$;

DROP SCHEMA IF EXISTS pam_security CASCADE;

SELECT 'DROP OWNED BY pm_jit_executor'
 WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pm_jit_executor')
\gexec

SELECT 'DROP ROLE pm_jit_executor'
 WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pm_jit_executor')
\gexec
