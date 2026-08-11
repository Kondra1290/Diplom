BEGIN;

INSERT INTO audit_event_types (code, name)
VALUES
  ('LDAP_USER_CREATE_REQUESTED', 'Запрошено создание пользователя LDAP'),
  ('LDAP_USER_CREATED', 'Пользователь LDAP создан'),
  ('LDAP_USER_CREATE_FAILED', 'Ошибка создания пользователя LDAP'),
  ('LDAP_USER_DELETE_REQUESTED', 'Запрошено удаление пользователя LDAP'),
  ('LDAP_USER_DELETED', 'Пользователь LDAP удалён'),
  ('LDAP_USER_DELETE_FAILED', 'Ошибка удаления пользователя LDAP')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

INSERT INTO audit_actions (code, name)
VALUES
  ('create_ldap_user', 'Создание пользователя LDAP'),
  ('delete_ldap_user', 'Удаление пользователя LDAP')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

INSERT INTO audit_object_types (code, name)
VALUES ('LDAP_USER', 'Пользователь LDAP')
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
