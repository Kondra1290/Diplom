\set ON_ERROR_STOP on

\connect protected_resource_demo

CREATE SCHEMA IF NOT EXISTS pam_security;
REVOKE ALL ON SCHEMA pam_security FROM PUBLIC;

CREATE OR REPLACE FUNCTION pam_security.create_jit_role(
  p_role_name text,
  p_password text,
  p_inherited_role text,
  p_expires_at timestamptz
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  IF p_role_name !~ '^pm_jit_[a-z0-9_]{1,55}$' THEN
    RAISE EXCEPTION 'invalid JIT role name';
  END IF;

  IF p_inherited_role NOT IN ('pm_demo_reader', 'pm_demo_editor') THEN
    RAISE EXCEPTION 'JIT inheritance target is not allowed';
  END IF;

  IF p_password IS NULL OR length(p_password) < 32 THEN
    RAISE EXCEPTION 'JIT password does not meet the minimum length';
  END IF;

  IF p_expires_at <= clock_timestamp()
     OR p_expires_at > clock_timestamp() + interval '24 hours' THEN
    RAISE EXCEPTION 'JIT expiration is outside the allowed interval';
  END IF;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role_name) THEN
    RAISE EXCEPTION 'JIT role already exists';
  END IF;

  EXECUTE format(
    'CREATE ROLE %I LOGIN PASSWORD %L VALID UNTIL %L NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1',
    p_role_name,
    p_password,
    p_expires_at
  );
  EXECUTE format('GRANT %I TO %I', p_inherited_role, p_role_name);
END;
$function$;

CREATE OR REPLACE FUNCTION pam_security.drop_jit_role(
  p_role_name text
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  IF p_role_name !~ '^pm_jit_[a-z0-9_]{1,55}$' THEN
    RAISE EXCEPTION 'invalid JIT role name';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role_name) THEN
    RETURN;
  END IF;

  PERFORM pg_terminate_backend(pid)
    FROM pg_stat_activity
   WHERE usename = p_role_name
     AND pid <> pg_backend_pid();

  EXECUTE format('DROP OWNED BY %I', p_role_name);
  EXECUTE format('DROP ROLE %I', p_role_name);
END;
$function$;

CREATE OR REPLACE FUNCTION pam_security.activate_identity_role(
  p_role_name text,
  p_password text,
  p_valid_until timestamptz
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  target_is_superuser boolean;
BEGIN
  IF p_role_name !~ '^[a-z][a-z0-9_]{0,62}$'
     OR p_role_name = 'postgres'
     OR p_role_name LIKE 'pg\_%' ESCAPE '\'
     OR p_role_name LIKE 'pm\_%' ESCAPE '\' THEN
    RAISE EXCEPTION 'invalid PAM identity role name';
  END IF;

  SELECT rolsuper
    INTO target_is_superuser
    FROM pg_roles
   WHERE rolname = p_role_name;

  IF target_is_superuser IS NULL THEN
    RAISE EXCEPTION 'PostgreSQL role % does not exist', p_role_name;
  END IF;
  IF target_is_superuser THEN
    RAISE EXCEPTION 'PAM identity role cannot be a PostgreSQL superuser';
  END IF;
  IF p_password IS NULL OR length(p_password) < 32 THEN
    RAISE EXCEPTION 'temporary password does not meet the minimum length';
  END IF;
  IF p_valid_until <= clock_timestamp()
     OR p_valid_until > clock_timestamp() + interval '60 seconds' THEN
    RAISE EXCEPTION 'temporary password validity is outside the allowed interval';
  END IF;

  EXECUTE format(
    'ALTER ROLE %I LOGIN PASSWORD %L VALID UNTIL %L',
    p_role_name,
    p_password,
    p_valid_until
  );
END;
$function$;

CREATE OR REPLACE FUNCTION pam_security.deactivate_identity_role(
  p_role_name text
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  IF p_role_name !~ '^[a-z][a-z0-9_]{0,62}$'
     OR p_role_name = 'postgres'
     OR p_role_name LIKE 'pg\_%' ESCAPE '\'
     OR p_role_name LIKE 'pm\_%' ESCAPE '\' THEN
    RAISE EXCEPTION 'invalid PAM identity role name';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_role_name) THEN
    RETURN;
  END IF;

  EXECUTE format('ALTER ROLE %I PASSWORD NULL VALID UNTIL ''infinity''', p_role_name);
END;
$function$;

REVOKE ALL ON FUNCTION pam_security.create_jit_role(text, text, text, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION pam_security.drop_jit_role(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION pam_security.activate_identity_role(text, text, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION pam_security.deactivate_identity_role(text) FROM PUBLIC;
ALTER FUNCTION pam_security.create_jit_role(text, text, text, timestamptz) OWNER TO postgres;
ALTER FUNCTION pam_security.drop_jit_role(text) OWNER TO postgres;
ALTER FUNCTION pam_security.activate_identity_role(text, text, timestamptz) OWNER TO postgres;
ALTER FUNCTION pam_security.deactivate_identity_role(text) OWNER TO postgres;

SELECT 'CREATE ROLE pm_jit_executor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 3'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pm_jit_executor')
\gexec

ALTER ROLE pm_jit_executor PASSWORD :'jit_executor_password';
ALTER ROLE pm_jit_executor SET statement_timeout = '5s';
GRANT CONNECT ON DATABASE protected_resource_demo TO pm_jit_executor;
GRANT USAGE ON SCHEMA pam_security TO pm_jit_executor;
GRANT EXECUTE ON FUNCTION pam_security.create_jit_role(text, text, text, timestamptz) TO pm_jit_executor;
GRANT EXECUTE ON FUNCTION pam_security.drop_jit_role(text) TO pm_jit_executor;
GRANT EXECUTE ON FUNCTION pam_security.activate_identity_role(text, text, timestamptz) TO pm_jit_executor;
GRANT EXECUTE ON FUNCTION pam_security.deactivate_identity_role(text) TO pm_jit_executor;
