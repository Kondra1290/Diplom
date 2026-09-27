# Разделение PAM-БД и защищаемой PostgreSQL-БД

## Итоговая схема

| Назначение | Кластер | Порт | Каталог данных | База |
| --- | --- | ---: | --- | --- |
| Состояние и аудит PAM | `16/main` | `5432` | `/var/lib/postgresql/16/main` | `password_manager` |
| Защищаемый ресурс | `16/target` | `5433` | `/var/lib/postgresql/16/target` | `protected_resource_demo` |

Это два процесса PostgreSQL с разными конфигурациями и `pg_hba.conf`. Endpoint
PAM-БД не входит в `ACCESS_TARGET_ALLOWLIST`; backend также явно запрещает
использовать его как цель PostgreSQL-коннектора.

Оба процесса остаются на VM `192.168.56.11` и запускаются от системной учётной
записи `postgres`. Такое размещение предотвращает случайное смешение endpoint и
ограничивает обычные роли целевой БД, но не является границей против
SQL-суперпользователя целевого кластера или компрометации ОС. Для production эти
кластеры следует перенести на разные VM или физические узлы.

## Перенос существующей базы

1. На Windows остановить backend и создать актуальную резервную копию PAM-БД:

```powershell
Set-Location C:\Users\X\Diplom
powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Stop
powershell.exe -ExecutionPolicy Bypass -File .\operations\backup-stack.ps1 -DatabaseOnly
```

2. На Ubuntu VM выполнить сценарий из общей папки. Он создаёт собственную копию
   `protected_resource_demo` и глобальных ролей до изменения кластера. Параметр
   `DROP_SOURCE_DATABASE=yes` удаляет исходную базу с порта `5432` только после
   успешного восстановления на `5433`:

```bash
sudo env \
  PAM_BACKEND_CIDR=192.168.56.1/32 \
  DROP_SOURCE_DATABASE=yes \
  bash /media/sf_Diplom/database/separate-postgres-clusters.sh
```

Сценарий копирует действующие TLS certificate/key/CA в закрытый каталог нового
кластера, сохраняет SCRAM-аутентификаторы ролей и заменяет `pg_hba.conf` обоих
кластеров узкими правилами для IP backend. Путь аварийной копии выводится в
конце выполнения.

3. На Windows обновить несекретные endpoint-настройки в защищённом `.env`:

```powershell
Set-Location C:\Users\X\Diplom
powershell.exe -ExecutionPolicy Bypass -File .\database\switch-to-remote-postgres.ps1 -PamPort 5432 -ResourcePort 5433
```

Скрипт создаёт `backend/.env.backup-<timestamp>`, добавляет
`POSTGRES_RESOURCE_HOST/PORT`, удаляет `192.168.56.11:5432` из target allowlist
и добавляет `192.168.56.11:5433`. Секреты не печатаются и не меняются.

4. Применить миграцию каталога и запустить стек:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\database\apply-schema.ps1
powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Start
```

## Проверка

На Ubuntu:

```bash
sudo pg_lsclusters
sudo -u postgres psql -X -p 5432 -d password_manager -Atc "SHOW data_directory;"
sudo -u postgres psql -X -p 5433 -d protected_resource_demo -Atc "SHOW data_directory;"
sudo -u postgres psql -X -p 5433 -d protected_resource_demo -Atc "SELECT to_regclass('demo.assets');"
sudo -u postgres psql -X -p 5432 -d postgres -Atc "SELECT 1 FROM pg_database WHERE datname = 'protected_resource_demo';"
```

Последняя команда не должна вернуть строку, если перенос запускался с
`DROP_SOURCE_DATABASE=yes`.

На Windows:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Status
Set-Location .\backend
npm.cmd run test:postgres-demo
npm.cmd run test:database-integrity
```

В статусе должны быть доступны `PostgreSQL PAM` на `5432` и
`PostgreSQL target` на `5433`. Каталог ресурсов и связанные credential
references должны указывать только на
`postgresql://192.168.56.11:5433/protected_resource_demo`.

## Откат

До удаления исходной базы достаточно остановить backend и вернуть созданную
копию `backend/.env.backup-<timestamp>`. После удаления исходной базы используйте
custom-format dump из каталога `password-manager-postgres-separation-*`,
восстановив его в кластер `16/main`; затем верните `.env` и старый `pg_hba.conf`
из того же каталога. Откат выполнять только в окно обслуживания.
