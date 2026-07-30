BEGIN;

CREATE TABLE IF NOT EXISTS resources (
  id serial PRIMARY KEY,
  code varchar(128) UNIQUE NOT NULL,
  name varchar(255) NOT NULL,
  description text,
  vault_mount varchar(128) NOT NULL,
  vault_path varchar(512) NOT NULL,
  allowed_action varchar(64) NOT NULL DEFAULT 'read_secret',
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO resources (
  code,
  name,
  description,
  vault_mount,
  vault_path,
  allowed_action,
  active
)
VALUES (
  'test-app',
  'Тестовое приложение',
  'Тестовый ресурс для проверки полного контура доступа',
  'secret',
  'test-app',
  'read_secret',
  true
)
ON CONFLICT (code) DO NOTHING;

INSERT INTO resources (
  code,
  name,
  description,
  vault_mount,
  vault_path,
  allowed_action,
  active
)
VALUES (
  'admin-panel',
  'Панель администратора',
  'Ресурс, доступный только администраторам',
  'secret',
  'admin-panel',
  'read_secret',
  true
)
ON CONFLICT (code) DO NOTHING;

CREATE TABLE IF NOT EXISTS access_requests (
  correlation_id uuid PRIMARY KEY,
  resource_id integer NOT NULL REFERENCES resources(id),
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz,
  actor_username varchar(128) NOT NULL,
  actor_role varchar(64),
  actor_groups text,
  action varchar(64) NOT NULL,
  status varchar(32) NOT NULL,
  ip_address varchar(64)
);

CREATE INDEX IF NOT EXISTS idx_access_requests_requested_at
  ON access_requests (requested_at);

CREATE INDEX IF NOT EXISTS idx_access_requests_actor_username
  ON access_requests (actor_username);

CREATE TABLE IF NOT EXISTS audit_event_types (
  id serial PRIMARY KEY,
  code varchar(64) UNIQUE NOT NULL,
  name varchar(128) NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_sources (
  id serial PRIMARY KEY,
  code varchar(64) UNIQUE NOT NULL,
  name varchar(128) NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_results (
  id serial PRIMARY KEY,
  code varchar(64) UNIQUE NOT NULL,
  name varchar(128) NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_severity_levels (
  id serial PRIMARY KEY,
  code varchar(32) UNIQUE NOT NULL,
  name varchar(128) NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_actions (
  id serial PRIMARY KEY,
  code varchar(64) UNIQUE NOT NULL,
  name varchar(128) NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_object_types (
  id serial PRIMARY KEY,
  code varchar(64) UNIQUE NOT NULL,
  name varchar(128) NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id bigserial PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now(),
  correlation_id uuid NOT NULL,
  event_type_id integer NOT NULL REFERENCES audit_event_types(id),
  source_id integer NOT NULL REFERENCES audit_sources(id),
  result_id integer NOT NULL REFERENCES audit_results(id),
  severity_id integer NOT NULL REFERENCES audit_severity_levels(id),
  action_id integer NOT NULL REFERENCES audit_actions(id),
  object_type_id integer NOT NULL REFERENCES audit_object_types(id),
  actor_username varchar(128) NOT NULL,
  actor_role varchar(64),
  actor_groups text,
  object_name varchar(255),
  ip_address varchar(64),
  message text
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_correlation_id
  ON audit_logs (correlation_id);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
  ON audit_logs (created_at);

COMMIT;
