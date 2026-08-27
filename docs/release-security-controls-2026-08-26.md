# Реализация мер подготовки Lightweight PAM к релизу

Документ фиксирует реализацию пунктов 1–6 и 9–11 согласованного плана. Перенос
Vault на отдельную виртуальную машину (пункт 8), break-glass-процедура из
пункта 7 и перевод PKI Vault на Intermediate CA из пункта 12 в этот этап не
входят.

## 1. Корректная модель Рутокен Lite

Рутокен Lite документирован как пассивный защищённый носитель ключевого
контейнера, а не как устройство, выполняющее RSA-подпись внутри токена. PAM
проверяет разрешённый сертификат, LDAP-права и владение ключом посредством
mTLS. Ограничения и отличие от активного криптографического токена описаны в
`docs/доступ-admin1-с-rutoken-lite.md`.

## 2. Защита политики согласования критических ресурсов

Для критических ресурсов политика согласования блокируется. Привилегированные
и аварийные служебные учётные записи автоматически делают ресурс критическим;
администратор не может снять согласование обычным редактированием ресурса.

Изменение политики оформляется отдельной заявкой администратора. Решение
принимает роль согласующего, причём автор не может согласовать собственную
заявку. После одобрения активные сессии ресурса закрываются. Администратор видит
состояние заявок, а согласующий — действия «Одобрить» и «Отклонить».

## 3–4. Ограниченный исполнитель PostgreSQL JIT

Backend больше не использует `postgres` для штатного создания временных ролей.
На целевой БД создаётся `pm_jit_executor`, которому разрешён только вызов двух
`SECURITY DEFINER`-функций в схеме `pam_security`.

Создаваемая JIT-роль явно получает `LOGIN`, `NOSUPERUSER`, `NOCREATEDB`,
`NOCREATEROLE`, `INHERIT`, `NOREPLICATION`, `NOBYPASSRLS`, ограничение одного
соединения и `VALID UNTIL`. Наследовать можно только `pm_demo_reader` или
`pm_demo_editor`. При закрытии сессии объекты временной роли удаляются, роль
удаляется, а соединения завершаются.

## 5. Production frontend без Vite preview

Production-режим `project.ps1` обслуживает готовый `frontend/dist` небольшим
HTTPS static server. Он разрешает только GET/HEAD, применяет CSP, HSTS,
`nosniff`, запрет iframe и `no-store`. Vite остаётся только development-
инструментом.

## 6. Проверяемое восстановление

Recovery drill формирует отчёт с хешем и версией manifest, результатами
восстановления PostgreSQL/Vault, измеренными RPO и RTO. Опционально после
восстановления запускается живой security-набор. Проверка restore требует и
новые таблицы политик, ревизии прав, оповещений и outbox.

## 9. AppRole response wrapping

В `.env` сохраняются только RoleID. Постоянные SecretID запрещены production-
проверкой. При запуске краткоживущий bootstrap-процесс уничтожает старые
accessors и выдаёт отдельные response-wrapped SecretID для backend и rotator.
Wrapping-токен действует 5 минут, SecretID — 10 минут и допускает один login.
Backend однократно выполняет unwrap в памяти и очищает ссылки после входа.

## 10. Оповещения безопасности

Критические события создают запись `security_alerts`. Администратор видит и
подтверждает их в консоли. При заданном HTTPS webhook в той же транзакции
создаётся outbox-задание; доставка выполняется без редиректов, с проверкой TLS,
таймаутом, ограничением тела и повторными попытками с backoff.

Настройки webhook необязательны:

- `SECURITY_ALERT_WEBHOOK_URL` — HTTPS URL получателя;
- `SECURITY_ALERT_WEBHOOK_CA_PATH` — CA частного получателя.

## 11. Периодическая ревизия прав

Каждое назначение хранит автора и дату назначения, последнюю ревизию и срок
следующей. Backend раз в шесть часов проверяет просроченные назначения и при
необходимости создаёт кампанию ревизии. Интервал назначения после подтверждения
— 90 дней.

Решение «подтвердить» переносит срок следующей проверки. Решение «отозвать»
удаляет назначение и немедленно закрывает активные сессии пользователя к этому
ресурсу. Действия записываются в защищённый аудит и при отзыве создают alert.

Настройки:

- `ACCESS_REVIEW_AUTOMATIC_ENABLED=true`;
- `ACCESS_REVIEW_INTERVAL_SECONDS=21600`.

## Ввод изменений в действие

Эти команды изменяют живые Vault/PostgreSQL и должны выполняться в окно
обслуживания после резервного копирования. Каждая команда приведена одной
строкой.

1. Применить основную миграцию:
   `Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\database\apply-schema.ps1`
2. Перенастроить backend AppRole:
   `Set-Location C:\Users\X\Diplom; node.exe .\vault\configure-approle.mjs`
3. Перенастроить rotation AppRole:
   `Set-Location C:\Users\X\Diplom; node.exe .\vault\configure-rotation-approle.mjs`
4. Создать ограниченный PostgreSQL JIT executor и записать его секрет в Vault:
   `Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\database\configure-postgres-demo.ps1`
5. Перезапустить стек:
   `Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Restart`
6. Выполнить локальную проверку релиза:
   `Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\release-check.ps1`

Живой тест выполняется отдельно после предупреждения владельца стенда:
`Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\release-check.ps1 -IncludeLive`

