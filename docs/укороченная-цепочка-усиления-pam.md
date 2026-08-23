# Укороченная цепочка усиления PAM

Документ описывает ввод в действие цепочки:

`024 + tests → break-glass → rotation locking/manual recovery → remote audit checkpoint → session_id в audit`.

Фактический безопасный порядок немного изменён: `session_id` включён в новую версию хеша журнала до удалённого checkpoint. Иначе удалённый сервер фиксировал бы контрольные точки старого формата, а следующая миграция сразу изменила бы формат защищаемых данных.

## 1. Жизненный цикл управляемых записей и тесты

Миграция `024-managed-account-lifecycle-and-session-accountability.sql` добавляет классификацию управляемых записей, фазы ротации и подробные метаданные сессии. После применения миграций локальная проверка выполняется командами:

`Set-Location C:\Users\X\Diplom\backend; npm.cmd run build; npm.cmd test -- --runInBand`

Эти команды не запускают и не останавливают рабочие сервисы.

## 2. Break-glass

Break-glass реализован как зашифрованный автономный пакет аварийной учётной записи. Пакет не зависит от доступности backend, Vault, PostgreSQL или LDAP. Открыть его можно только закрытым RSA-ключом ответственного за восстановление.

Создание пакета:

`Set-Location C:\Users\X\Diplom; node .\operations\create-break-glass-package.mjs --target grafana-emergency --username emergency-admin --recipient-cert D:\offline\recovery-public.pem --out D:\offline\grafana-emergency.breakglass.json`

Аварийное открытие:

`Set-Location C:\Users\X\Diplom; node .\operations\open-break-glass-package.mjs --package D:\offline\grafana-emergency.breakglass.json --private-key E:\recovery\recovery-private.pem --incident-log D:\offline\break-glass-incidents.ndjson`

Закрытый ключ и пакет должны находиться вне хоста PAM и не храниться вместе. После применения аварийной записи её пароль необходимо сменить, а пакет — сформировать заново. Скрипт фиксирует факт открытия в автономном журнале, но организационно требуется отдельное хранение копии этого журнала.

## 3. Блокировка ротации и ручное восстановление

Миграция `025-rotation-locking-and-manual-recovery.sql` переносит блокировку с ресурса на управляемую учётную запись. Поэтому два ресурса, использующие один секрет, больше не могут одновременно менять один пароль.

После исчерпания `CREDENTIAL_ROTATION_MAX_RECOVERY_ATTEMPTS` задание получает статус `MANUAL_RECOVERY_REQUIRED`, а ресурс остаётся отключённым. Администратор видит этот статус и запускает повторную сверку кнопкой «Повторить восстановление» или запросом:

`POST /admin/resources/rotations/{jobId}/retry`

Ручное восстановление не позволяет просто отметить ошибку завершённой: backend сначала доказывает, какой пароль принимает целевая система, синхронизирует Vault и только затем включает ресурс.

## 4. Session ID и версия хеша аудита

Миграция `026-audit-session-link-and-hash-version.sql` добавляет `session_id` в журнал аудита и вводит вторую версию hash-chain. Старые строки остаются с версией 1 и не переписываются. Новые строки используют версию 2, в хеш которой входит идентификатор сессии.

Проверка целостности автоматически поддерживает обе версии:

`Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:integrity`

## 5. Удалённый audit checkpoint

Backend периодически получает вершину hash-chain, подписывает её неэкспортируемым ключом Vault Transit и отправляет по mTLS на независимый сервер. Получатель проверяет подпись, запрещает откат номера события и сохраняет append-only NDJSON.

На хосте Vault один раз повторно выполните настройку AppRole, чтобы создать ключ Transit и обновить минимальную политику:

`Set-Location C:\Users\X\Diplom; node .\vault\configure-approle.mjs`

Получатель запускается на отдельном хосте, не на машине backend/PostgreSQL:

`$env:AUDIT_RECEIVER_HOST='0.0.0.0'; $env:AUDIT_RECEIVER_PORT='9443'; $env:AUDIT_RECEIVER_TLS_KEY_PATH='D:\audit-receiver\server-key.pem'; $env:AUDIT_RECEIVER_TLS_CERT_PATH='D:\audit-receiver\server-cert.pem'; $env:AUDIT_RECEIVER_CLIENT_CA_PATH='D:\audit-receiver\client-ca.pem'; $env:AUDIT_CHECKPOINT_PUBLIC_KEY_PATH='D:\audit-receiver\audit-checkpoint-public-key.pem'; $env:AUDIT_RECEIVER_STORAGE_PATH='D:\audit-receiver\checkpoints.ndjson'; node C:\audit-receiver\remote-audit-checkpoint-receiver.mjs`

До появления независимого сервера функция безопасно выключена. Для включения в `backend/.env` предварительно создаётся резервная копия, затем задаются:

```dotenv
AUDIT_CHECKPOINT_ENABLED=true
AUDIT_CHECKPOINT_URL=https://audit-receiver.corp.test:9443/v1/checkpoints
AUDIT_CHECKPOINT_INTERVAL_SECONDS=300
AUDIT_CHECKPOINT_CA_PATH=C:\secure\audit-receiver-ca.pem
AUDIT_CHECKPOINT_CERT_PATH=C:\secure\backend-audit-client-cert.pem
AUDIT_CHECKPOINT_KEY_PATH=C:\secure\backend-audit-client-key.pem
AUDIT_CHECKPOINT_TRANSIT_MOUNT=transit
AUDIT_CHECKPOINT_TRANSIT_KEY=pam-audit-checkpoint
```

После перезапуска backend статус виден системному администратору через `GET /audit/checkpoint`, принудительная отправка — `POST /audit/checkpoint`. Значение `lastDeliveredAt` должно обновиться, а на независимом сервере должна появиться новая строка с корректной подписью.

## 6. Ввод миграций

Миграции применяются штатным реестром контрольных сумм:

`Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\database\apply-schema.ps1`

После применения нужен перезапуск backend. Удалённый checkpoint оставляют выключенным, пока не подготовлены отдельный сервер, mTLS-сертификаты и независимое место хранения журнала.
