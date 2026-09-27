\set ON_ERROR_STOP on

SELECT 'CREATE ROLE pm_demo_editor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 5'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pm_demo_editor')
\gexec

SELECT 'CREATE ROLE pm_demo_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 5'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pm_demo_reader')
\gexec

ALTER ROLE pm_demo_editor PASSWORD :'editor_password';
ALTER ROLE pm_demo_reader PASSWORD :'reader_password';
ALTER ROLE pm_demo_editor SET statement_timeout = '5s';
ALTER ROLE pm_demo_reader SET statement_timeout = '5s';
ALTER ROLE pm_demo_reader SET default_transaction_read_only = on;

-- Identity-mapped PAM sessions use a PostgreSQL role with the same name as
-- the LDAP user. These roles have no persistent password and remain unable to
-- log in until the short-lived session activation function enables them.
SELECT 'CREATE ROLE petrov NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'petrov')
\gexec

SELECT 'CREATE ROLE ivanov NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ivanov')
\gexec

ALTER ROLE petrov NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1 PASSWORD NULL VALID UNTIL 'infinity';
ALTER ROLE ivanov NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1 PASSWORD NULL VALID UNTIL 'infinity';
REVOKE pm_demo_reader, pm_demo_editor FROM petrov, ivanov;
GRANT pm_demo_editor TO petrov;
GRANT pm_demo_reader TO ivanov;

SELECT format('CREATE DATABASE protected_resource_demo OWNER %I', current_user)
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'protected_resource_demo')
\gexec

REVOKE ALL ON DATABASE protected_resource_demo FROM PUBLIC;
GRANT CONNECT ON DATABASE protected_resource_demo TO pm_demo_editor, pm_demo_reader;

\connect protected_resource_demo

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS demo AUTHORIZATION CURRENT_USER;

CREATE TABLE IF NOT EXISTS demo.assets (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name varchar(120) NOT NULL,
  description varchar(500) NOT NULL,
  status varchar(32) NOT NULL DEFAULT 'active',
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS demo.departments (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name varchar(120) NOT NULL UNIQUE,
  manager varchar(120) NOT NULL,
  location varchar(120) NOT NULL
);

INSERT INTO demo.assets (name, description, status)
SELECT 'Application server', 'Демонстрационный сервер приложений', 'active'
WHERE NOT EXISTS (SELECT 1 FROM demo.assets);

INSERT INTO demo.departments (name, manager, location)
SELECT source.name, source.manager, source.location
FROM (VALUES
  ('Infrastructure', 'Petr Petrov', 'Moscow'),
  ('Security', 'Ivan Ivanov', 'Moscow')
) AS source(name, manager, location)
ON CONFLICT (name) DO NOTHING;

REVOKE ALL ON SCHEMA demo FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA demo FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA demo FROM PUBLIC;
GRANT USAGE ON SCHEMA demo TO pm_demo_editor, pm_demo_reader;
GRANT CREATE ON SCHEMA demo TO pm_demo_editor;
GRANT SELECT ON ALL TABLES IN SCHEMA demo TO pm_demo_reader;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA demo TO pm_demo_editor;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA demo TO pm_demo_editor;
ALTER DEFAULT PRIVILEGES IN SCHEMA demo REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA demo GRANT SELECT ON TABLES TO pm_demo_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA demo GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO pm_demo_editor;
ALTER DEFAULT PRIVILEGES IN SCHEMA demo GRANT USAGE, SELECT ON SEQUENCES TO pm_demo_editor;
ALTER DEFAULT PRIVILEGES FOR ROLE pm_demo_editor IN SCHEMA demo REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE pm_demo_editor IN SCHEMA demo GRANT SELECT ON TABLES TO pm_demo_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE pm_demo_editor IN SCHEMA demo REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE pm_demo_editor IN SCHEMA demo GRANT SELECT ON SEQUENCES TO pm_demo_reader;
