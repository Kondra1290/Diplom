# Password Manager

Учебный менеджер управляемого доступа с аутентификацией по клиентскому
сертификату. Закрытый ключ хранится либо на аппаратном токене, либо в TPM
доверенного рабочего места. Пользователь получает сессию в целевом ресурсе, но
не получает его логин и пароль.

Поток доступа:

```text
client certificate -> OpenLDAP -> OPA -> Vault -> target login -> access session -> PostgreSQL audit
```

Пользователь не вводит логин и пароль. Имя определяется из `CN` клиентского
сертификата, после чего backend получает группы и атрибуты пользователя из
OpenLDAP.

Аппаратные токены и программные клиентские сертификаты — два поддерживаемых
способа входа. Для одного пользователя может действовать только один из них:
аппаратная и программная привязки одновременно запрещены.

Актуальное описание сервисов, ролей, взаимодействия, протоколов и мер
безопасности находится в [архитектурной документации](docs/architecture/README.md).
Там же собраны исходники схем PlantUML.

## Локальные компоненты

- NestJS backend с обязательным mTLS;
- React/Vite frontend;
- OpenLDAP на Ubuntu VM;
- OPA;
- HashiCorp Vault;
- PostgreSQL.

## Файлы, которых нет в Git

Репозиторий намеренно не содержит:

- `backend/.env` и его резервные копии;
- клиентские сертификаты, PFX и закрытые ключи;
- `vault/data`, `vault/runtime` и локальный bootstrap;
- `node_modules`, `dist`, логи и резервные копии;
- `opa/opa.exe` и `vault/vault.exe`.

Локально используются OPA `1.18.2` и Vault `2.0.3`. После клонирования
скачайте Windows AMD64 архивы с официальных страниц релизов и поместите
исполняемые файлы в `opa\opa.exe` и `vault\vault.exe`.

## Запуск

Полная последовательность настройки и запуска:

- `docs/запуск-сервисов.md`;
- `docs/настройка-ldaps-ubuntu.md`;
- [`docs/lan-demo-domain.md`](docs/lan-demo-domain.md) — доступ с физических
  устройств и виртуальных машин по локальному тестовому домену.
- `docs/эксплуатация-и-резервное-копирование.md`.

После клонирования сначала проверьте наличие локальных файлов, которые не
публикуются в Git:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\check-prerequisites.ps1
```

Воспроизводимые npm-зависимости устанавливаются из lock-файлов отдельной
командой:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\install-dependencies.ps1
```

Установщик не создаёт и не изменяет `.env`, сертификаты или данные Vault.
Эти материалы необходимо восстановить из защищённой локальной резервной копии,
после чего снова выполнить `check-prerequisites.ps1`.

Для полного security-smoke дополнительно проверяются сертификаты `ivanov`,
`petrov` и `unknown-user`:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\check-prerequisites.ps1 -ForSecurityTests
```

Проверка не изменяет `.env`, сертификаты, Vault или состояние сервисов и не
выводит значения паролей, RoleID и SecretID.

После локальной настройки запустить стенд можно одной командой:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Start
```

Единый `project.ps1` поддерживает действия `Start`, `Restart`, `Stop` и
`Status`. `Start` и `Restart` по умолчанию запускают production-сборки backend
и frontend с усиленными HTTP-заголовками. Режим Vite/Nest для локальной
отладки включается только явно параметром `-Development`.

Проверить состояние:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Status
```

PAM-БД и защищаемая PostgreSQL-БД работают в разных кластерах на портах
`5432` и `5433` с отдельными каталогами данных. Перенос существующего стенда
описан в [инструкции по разделению PostgreSQL](docs/разделение-postgresql-кластеров.md).

Выполнить единую автономную проверку сборок, unit-тестов, OPA, сертификатов и
эксплуатационных скриптов:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\release-check.ps1
```

Живые e2e/security-сценарии запускаются той же командой с `-IncludeLive` только
после запуска всего стенда. Подготовка нового пути Vault выполняется
`vault\configure-resource.mjs`; значение секрета читается из отдельного
локального JSON-файла и не передаётся через backend или PostgreSQL.

Read-only проверки целостности выполняются командами
`npm.cmd run test:database-integrity` и `npm.cmd run test:catalog` из каталога
`backend`. Вторая команда проверяет наличие каждого активного секрета и право
AppRole на чтение, но никогда не печатает значения.

Production API не публикует диагностические маршруты прямой проверки Vault или
OPA: доступ выполняется только через штатный поток mTLS, LDAP и политику OPA.
Секрет используется только backend для входа в целевое ПО и не включается в
API-ответ. Демонстрационный коннектор обменивает пароль на серверную cookie,
проксирует интерактивное приложение и выполняет logout при закрытии доступа.
Backend и frontend запрещают HTTP-кэширование чувствительных
данных и отправляют CSP/HSTS и остальные защитные заголовки. Настройка
демонстрации описана в `docs/доступ-без-раскрытия-секрета.md`.

Исходящие соединения коннектора ограничены настройкой
`ACCESS_TARGET_ALLOWLIST`. Сессия привязана к клиентскому сертификату,
автоматически закрывается по TTL, а потерянные после перезапуска backend
`ACTIVE`-сессии восстанавливаются в состояние `CLOSED` с записью аудита.

Для быстрого подключения дополнительных HTTPS-сервисов реализован каталог
версионированных профилей коннекторов. Универсальный профиль выполняет вход
`POST/JSON`, оставляет session cookie только на backend и проксирует лишь
разрешённые администратором пути и методы. Порядок регистрации служебной
учётной записи и ограничения совместимости описаны в
[`docs/профили-коннекторов.md`](docs/профили-коннекторов.md).

## Grafana и контекстная политика

Grafana регистрируется как ресурс `grafana` с коннектором
`grafana_basic_proxy`. Backend получает отдельную учётную запись Viewer из
`secret/grafana`, проверяет её через Grafana API и проксирует запросы по
`/grafana/`, не передавая логин или пароль браузеру. Ресурс из миграции 004
изначально выключен и включается только после настройки Vault и LDAP-группы
`grafana-users`.

OPA получает серверный контекст `request.ip_address` и
`request.requested_at`. Разрешённые сети, часовой пояс, рабочие часы и дни для
Grafana находятся в `opa/access-data.json`. Время от frontend не принимается.
