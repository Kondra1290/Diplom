BEGIN;

UPDATE resources
SET
  name = 'Административное демо-приложение',
  description = 'Целевой демонстрационный ресурс для проверки доступа администратора; не является консолью управления Password Manager',
  updated_at = now()
WHERE code = 'admin-panel';

COMMIT;
