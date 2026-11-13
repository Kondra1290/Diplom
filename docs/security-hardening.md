# Усиление безопасности стенда

Документ описывает проверяемые меры усиления для текущей версии проекта. Пользователь приложения по-прежнему не вводит логины и пароли: доступ строится по цепочке клиентский сертификат -> LDAP -> OPA -> Vault -> целевой ресурс.

## 1. Усиление аудита Vault

Vault audit включается отдельным file audit device. Скрипт не выводит root token и не пишет значения секретов в лог.

Команда настройки: `Set-Location C:\Users\X\Diplom; node.exe .\vault\configure-audit.mjs`

Ожидаемый результат: файл `C:\Users\X\Diplom\vault\runtime\audit\vault-audit.log` появляется после обращений backend к Vault. Vault audit HMAC-маскирует чувствительные поля, поэтому это журнал фактов доступа, а не журнал паролей.

`project.ps1 Start` запускает эту настройку автоматически после `unseal`.

## 2. Усиление AppRole

Для backend используются две разные AppRole:

- `password-manager-backend` читает только разрешённые секреты.
- `password-manager-rotator` читает и обновляет только управляемые секреты для ротации.

Обе роли настроены как short-lived batch tokens, без default policy, с привязкой к loopback CIDR. В `.env` сохраняются только RoleID. При запуске локальный bootstrap-процесс выдаёт отдельные response-wrapped SecretID: wrapping-токен действует 5 минут, SecretID — 10 минут и допускает ровно один AppRole login. Backend и rotator однократно разворачивают их в памяти. Предыдущие accessors уничтожаются, а production-проверка отклоняет конфигурацию с `VAULT_SECRET_ID` или `VAULT_ROTATION_SECRET_ID` в `.env`.

Проверка живого Vault без вывода секретов: `Set-Location C:\Users\X\Diplom; node.exe .\vault\check-security.mjs`

Команды настройки: `Set-Location C:\Users\X\Diplom; node.exe .\vault\configure-approle.mjs`

Команда настройки ротации: `Set-Location C:\Users\X\Diplom; node.exe .\vault\configure-rotation-approle.mjs`

## 3. Автоматическая ротация учётных записей ресурсов

Backend поддерживает автоматическую ротацию по расписанию. В текущей конфигурации стенда она включена: `CREDENTIAL_ROTATION_AUTOMATIC_ENABLED=true`. Первый цикл выполняется только после истечения полного интервала с момента запуска backend, поэтому обычный перезапуск не вызывает немедленную смену паролей.

Интервал в часах: `CREDENTIAL_ROTATION_INTERVAL_HOURS=24`

Ротация поддерживается для обычных управляемых профилей `demo_cookie_proxy`, `grafana_basic_proxy`, `postgres_broker`. Привилегированные тестовые ресурсы `grafana-admin-test` и `postgres-superuser-test` поддерживают только разовую ручную ротацию из консоли системного администратора с отдельным подтверждением. Автоматический планировщик их не меняет, чтобы сбой фоновой операции не уничтожил аварийный административный доступ.

Для `postgres-superuser-test` коннектор принимает только ожидаемую роль `postgres` и точный Vault-путь назначенной служебной учётной записи. Для `grafana-admin-test` пароль меняется самой учётной записью через защищённую серверную сессию Grafana. Старый пароль откатывается при ошибке обновления Vault; при прерывании используется общий staged-recovery механизм.

## 4. Автоматическое восстановление после сбоя ротации

Перед изменением целевого ресурса новый кандидат сохраняется во временном пути `rotation-pending/<job-id>/...` внутри Vault. PostgreSQL содержит только пути и номера версий, но не пароль. Если backend остановился между сменой пароля в ресурсе и CAS-записью основной версии Vault, при следующем запуске проверяются текущая и staged-версия. Рабочая версия фиксируется в основном пути, staged-секрет удаляется, задание переводится в `RECOVERED`, а ресурс возвращается в исходное состояние.

Для отключения автоматической проверки добавьте в `.env`: `CREDENTIAL_ROTATION_AUTO_RECOVERY_ENABLED=false`

## 5. Защита журнала аудита от изменений

Миграция `020-audit-immutability-and-rotation-recovery.sql` добавляет PostgreSQL-триггеры, которые блокируют `UPDATE`, `DELETE` и `TRUNCATE` для `audit_logs`. Миграция `021-audit-hash-chain-and-rotation-staging.sql` связывает записи SHA-256 hash-chain: изменение содержимого или порядка записей обнаруживается проверкой целостности.

Применить миграции: `Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\database\apply-schema.ps1`

Проверить целостность БД: `Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:database-integrity`

Ограничение: владелец сервера PostgreSQL или superuser технически может отключить триггеры. Для production это решается отдельной ролью владельца схемы, минимальными правами backend-роли и внешним архивированием audit backup.

## 6. Дополнительное SSRF-усиление

Для HTTP/Grafana/demo-коннекторов действуют ограничения:

- только `https://`;
- только `host:port` из `ACCESS_TARGET_ALLOWLIST`;
- без логина, пароля и fragment в URL;
- без HTTP redirect follow;
- без прокси из окружения;
- только разрешённые методы из контракта коннектора;
- query с управляющими символами или слишком большой длиной отклоняется;
- внешние `Location` от Grafana не передаются браузеру.
- по умолчанию разрешены только literal IP-адреса, поэтому DNS rebinding исключён; DNS-имена требуют осознанного включения `ACCESS_TARGET_ALLOW_DNS_HOSTNAMES=true`.

PostgreSQL-демо ограничен credential-free loopback URL конкретной демонстрационной базы.

## 7. Формальный контракт коннекторов

Контракт находится в `backend/src/access/resource-connector-contract.ts`. В нём задано:

- тип коннектора;
- человекочитаемое имя;
- используется ли HTTP proxy;
- поддерживается ли ротация;
- поддерживается ли аудит действий внутри ресурса;
- список разрешённых HTTP-методов.
- схему реквизитов, вид серверной сессии, допустимые протоколы, стратегию ротации и восстановления.

Этот контракт используется каталогом ресурсов, ротацией и web-прокси, чтобы разные части backend не расходились в понимании возможностей ресурса.

## 8. Расширение аудита действий внутри ресурсов

Добавлены события:

- `TARGET_RESOURCE_READ`;
- `TARGET_RESOURCE_CHANGED`;
- `CREDENTIAL_ROTATION_RECOVERED`.

PostgreSQL broker пишет чтение списка таблиц, чтение таблицы, вставку, изменение и удаление строк. Demo/Grafana proxy пишет изменяющие HTTP-запросы и обращения к API. Фиксируются как успешные, так и неуспешные операции; значения полей, пароли и query string в аудит не попадают.

## 9. Полная процедура backup и recovery

Backup создаёт:

- PostgreSQL custom dump;
- cold backup файлового хранилища Vault;
- архив Vault audit log, если он существует;
- `manifest.json` с SHA-256 для каждого файла.
- `manifest.sig` с RSA-SHA256 подписью манифеста; изменение самого манифеста обнаруживается до восстановления.

Backup БД: `Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\backup-stack.ps1 -DatabaseOnly`

Полный backup PostgreSQL + Vault: `Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Stop; powershell.exe -ExecutionPolicy Bypass -File .\operations\backup-stack.ps1`

Проверка подписи и checksum без создания временной БД: `Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\test-restore.ps1 -SkipDatabaseRestore`

Полная проверка восстановления во временной БД: `Set-Location C:\Users\X\Diplom; $maintenancePassword=Read-Host "Пароль обслуживающей роли PostgreSQL" -AsSecureString; & .\operations\test-restore.ps1 -MaintenanceUser postgres -MaintenancePassword $maintenancePassword`

Полная проверка во временной БД требует отдельную обслуживающую роль PostgreSQL с `CREATEDB`; backend-роли это право выдавать нельзя.

Ограничение: Vault cold backup корректен только при остановленном Vault. Для production нужен отдельный защищённый backup PKI-материалов, включая ключ, которым обёрнут bootstrap.

## 10. Резервирование согласования при создании сессии

Одобренное согласование больше не расходуется до обращения к Vault и целевому ресурсу. При повторном запросе пользователя выполняется переход `APPROVED -> RESERVED`. Резерв содержит случайный UUID и действует не более двух минут, но никогда не дольше исходного срока согласования.

После успешной аутентификации в ресурсе, регистрации сессии и записи её параметров выполняется условный переход `RESERVED -> CONSUMED`. Переход проверяет одновременно идентификатор согласования, состояние, UUID резерва и его срок. Поэтому два параллельных запроса не могут использовать одно разрешение.

При ошибке Vault, коннектора, повторной проверке отключённого ресурса или регистрации сессии выполняется `RESERVED -> APPROVED`, и пользователь может повторить создание сессии. Если к этому моменту исходный срок согласования закончился, устанавливается `EXPIRED`. Просроченные резервы восстанавливаются при следующем чтении или использовании согласований; это также закрывает сценарий аварийного завершения backend.

В аудит добавлены события `ACCESS_APPROVAL_RESERVED` и `ACCESS_APPROVAL_RELEASED`. Миграция `086-access-approval-reservations.sql` добавляет поля резерва и ограничения целостности состояния.

## 11. Тесты безопасности и отказов

Базовые unit-тесты: `Set-Location C:\Users\X\Diplom\backend; npm.cmd test -- --runInBand`

Проверка сборки: `Set-Location C:\Users\X\Diplom\backend; npm.cmd run build`

Проверка живого стенда: `Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:preflight`

Полный live-набор безопасности: `Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:security`

Проверка resource-disable fail-closed: `Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:resource-disable`

Проверка brokered sessions: `Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:sessions`

Проверка ротации: `Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:rotation-status`

Проверка запрета изменения аудита и hash-chain: `Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:audit-immutability`

Комплексная release-проверка с live-тестами: `Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\release-check.ps1 -IncludeLive`
