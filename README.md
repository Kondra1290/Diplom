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

После локальной настройки запустить стенд можно одной командой:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\start-stack.ps1
```

Проверить состояние:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\status-stack.ps1
```
