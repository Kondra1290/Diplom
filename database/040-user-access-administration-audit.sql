BEGIN;

INSERT INTO audit_event_types (code, name)
VALUES
  (
    'LDAP_USER_RESOURCE_ACCESS_GRANTED',
    'Пользователю назначен доступ к ресурсу'
  ),
  (
    'LDAP_USER_RESOURCE_ACCESS_REVOKED',
    'У пользователя отозван доступ к ресурсу'
  ),
  (
    'LDAP_USER_SESSIONS_TERMINATED',
    'Активные сессии пользователя завершены администратором'
  )
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
