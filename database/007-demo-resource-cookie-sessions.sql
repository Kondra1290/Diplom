BEGIN;

UPDATE resources
SET connector_type = 'demo_cookie_proxy',
    description = CASE code
      WHEN 'test-app' THEN 'Интерактивное приложение с серверной cookie-сессией для сотрудников'
      WHEN 'admin-panel' THEN 'Интерактивная административная панель с серверной cookie-сессией'
      ELSE description
    END,
    updated_at = now()
WHERE code IN ('test-app', 'admin-panel');

COMMIT;
