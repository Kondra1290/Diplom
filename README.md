# Password Manager

Учебный менеджер секретов с аутентификацией по клиентскому сертификату.

Поток доступа:

```text
client certificate -> OpenLDAP -> OPA -> Vault -> PostgreSQL audit
```

Пользователь не вводит логин и пароль. Имя определяется из `CN` клиентского
сертификата, после чего backend получает группы и атрибуты пользователя из
OpenLDAP.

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
`Status`. По умолчанию он собирает приложения, проверяет production readiness,
запускает backend через `start:prod`, frontend через HTTPS preview и выполняет
integration preflight. Для режима разработки используется параметр
`-Development`.

Проверить состояние:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Status
```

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
OPA: доступ к секрету выполняется только через штатный поток mTLS, LDAP и
политику OPA. Полученный секрет автоматически скрывается интерфейсом через
60 секунд. Backend и frontend запрещают HTTP-кэширование чувствительных данных
и отправляют CSP/HSTS и остальные защитные заголовки.
