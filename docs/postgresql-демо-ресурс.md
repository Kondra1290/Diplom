# Демонстрационный ресурс PostgreSQL

Ресурс `postgres-demo` — отдельная база `protected_resource_demo`, не связанная с
служебной базой `password_manager`. Пользователь не получает логин или пароль
PostgreSQL. Backend читает соответствующий секрет из Vault, создаёт
сертификатно-привязанную сессию и предоставляет ограниченный интерфейс просмотра
таблиц.

Права разграничиваются на двух уровнях:

- OPA разрешает ресурс только `petrov` и `ivanov` с доверенного IP в разрешённое время;
- PostgreSQL-роль `pm_demo_editor` для Petrov имеет `SELECT`, `INSERT`, `UPDATE`, `DELETE`;
- PostgreSQL-роль `pm_demo_reader` для Ivanov имеет только `SELECT` и включённый `default_transaction_read_only`.

В браузере нельзя отправить произвольный SQL. Backend разрешает работу только с
таблицами схемы `demo`, проверяет имена таблиц и столбцов и использует
параметризованные запросы.

## Первичная настройка

Vault и PostgreSQL должны быть запущены, а Vault — разблокирован. Выполнить в
Windows PowerShell одну команду:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\database\configure-postgres-demo.ps1
```

Скрипт запросит имя PostgreSQL superuser (обычно `postgres`) и его пароль через
скрытый ввод. Пароли двух целевых ролей генерируются автоматически, в консоль не
выводятся и записываются только в Vault:

- `secret/postgres-demo/petrov`;
- `secret/postgres-demo/ivanov`.

Скрипт создаёт две демонстрационные таблицы, проверяет разрешённую запись Petrov,
запрещённую запись Ivanov и только после успешных проверок включает ресурс в
каталоге.

## Перезапуск и проверка

После настройки перезапустить локальный стек:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Restart
```

Затем выполнить живой тест:

```powershell
Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:postgres-demo
```

Ожидаемый результат: Petrov читает и изменяет данные, Ivanov читает данные, а
его попытка записи получает HTTP 403. Тестовая запись после проверки удаляется.

В пользовательском интерфейсе выбрать ресурс «PostgreSQL: демонстрационная база
данных», нажать «Получить доступ», затем «Открыть ресурс». Для Petrov появятся
кнопки добавления, изменения и удаления; для Ivanov будет доступен только просмотр.

Текущее окно политики — по рабочим дням с 08:00 до 23:00 по `Europe/Moscow`.
Настройки находятся в разделе `policy_config.postgres_demo` файла
`C:\Users\X\Diplom\opa\access-data.json`.
