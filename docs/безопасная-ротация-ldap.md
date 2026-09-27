# Безопасная служебная запись и ротация LDAP

## Итоговая модель

Backend больше не использует `cn=admin,dc=corp,dc=test`. Все штатные операции
выполняет запись:

`uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test`

Её ACL разрешают управлять пользователями в `ou=People`, прикладными группами
ресурсов и только атрибутами членства группы `admins`. Это позволяет консоли
назначать и снимать роль системного администратора, но не позволяет менять
саму запись группы, `cn=config` и другие служебные записи. Пароль находится в
`secret/ldap-service-account`, не хранится в `.env` и меняется самим backend
через LDAPS.

Для ранее развёрнутого LDAP узкое право на управление членством `admins`
добавляется один раз локально на LDAP-сервере:

```bash
sudo bash /media/sf_Diplom/ldap/enable-system-admin-group-management.sh
```

Установлен Vault Community 2.0.3. Встроенные self-managed static roles LDAP
Secrets Engine требуют Vault Enterprise, поэтому проект использует
Community-совместимый механизм: backend меняет собственный пароль
`pm-ldap-manager` стандартной Password Modify operation и обновляет KV v2 с
CAS. Если запись Vault не удалась, LDAP-пароль возвращается к предыдущему
значению.

## Порядок миграции

### 1. Подготовить OpenLDAP на Ubuntu

Команда запускается в одну строку:

```bash
sudo bash /media/sf_Diplom/ldap/prepare-pm-ldap-manager.sh
```

Скрипт один раз запросит текущий пароль `cn=admin`, создаст
`ou=ServiceAccounts`, служебную запись и ограниченные ACL. В конце он покажет
одноразовый пароль `pm-ldap-manager`. Его нужно сразу перенести в следующий
шаг, не сохранять в заметках и не отправлять в сообщения.

Повторный запуск распознаёт уже установленный полный набор ACL и не добавляет
дубликаты. Если обнаружена только часть ожидаемых правил, скрипт ничего не
изменяет и требует проверить конфигурацию вручную либо восстановить резервную
копию.

На этом этапе пароль RootDN ещё действует, чтобы ошибку ACL можно было безопасно
исправить.

### 2. Передать одноразовый пароль в Vault на Windows

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\vault\configure-ldap-service-account.ps1
```

Скрипт запросит пароль дважды и до изменения Vault проверит реальный LDAPS bind
ограниченной учётной записью. Только после успешной проверки он передаст секрет
в Vault, удалит временный JSON, обновит обе AppRole-политики и создаст резервную
копию `.env`. Значение пароля в вывод не попадает.

Если отображается сообщение `LDAP rejected the supplied service-account
credentials`, Vault не изменён. Нужно повторить команду и ввести полный
одноразовый пароль, показанный Ubuntu, а не пароль `cn=admin`.

### 3. Перезапустить локальные сервисы

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Restart
```

Через несколько секунд backend выполнит первую ротацию. Исходный одноразовый
пароль после этого должен перестать работать.

### 4. Проверить управление LDAP

Перед живым тестом backend и остальные сервисы должны быть запущены. Тест создаёт
временного LDAP-пользователя, меняет его группы, удаляет пользователя и проверяет
аудит:

```powershell
Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:admin-users
```

Ожидаемый результат: JSON с `created`, `accessUpdated`, `deleted` и
`auditChain: complete`.

Старый одноразовый пароль можно проверить на Ubuntu. После первой ротации команда
должна завершиться `Invalid credentials`:

```bash
LDAPTLS_CACERT=/etc/ldap/tls/ca.crt ldapwhoami -x -H ldaps://ldap.corp.test:636 -D "uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test" -W
```

### 5. Отключить удалённый пароль RootDN

Выполнять только после успешного `test:admin-users`:

```bash
sudo bash /media/sf_Diplom/ldap/disable-ldap-root-password.sh
```

Скрипт запросит подтверждение и последний раз текущий пароль `cn=admin`, удалит
`userPassword` обычной записи (если она существует), удалит `olcRootPW` и
проверит, что удалённый bind больше невозможен.

После этого аварийное управление выполняется только локально пользователем
Ubuntu с `sudo` через `ldapi:///` и SASL EXTERNAL.

### 6. Удалить старый RootDN-секрет из Vault

После повторного успешного живого теста:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\vault\remove-legacy-ldap-root-secret.ps1
```

Скрипт без вывода значений уничтожит все версии `secret/ldap-management`.

## Восстановление

Если пароль LDAP изменился, но Vault оказался недоступен и автоматический откат
не сработал, backend выдаст сообщение о необходимости ручного восстановления.
Администратор Ubuntu должен локально назначить `pm-ldap-manager` новый временный
пароль через `ldapi:///`, повторить настройку Vault и перезапустить backend.

Пока удалённый RootDN ещё не отключён, новый временный пароль ограниченной
записи можно назначить интерактивно одной командой (пароли не помещаются в
аргументы процесса):

```bash
sudo ldappasswd -x -H ldapi:/// -D "cn=admin,dc=corp,dc=test" -W -S "uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test"
```

Файлы `/etc/ldap/slapd.d` вручную не редактируются. Перед изменением ACL нужно
создать резервную копию конфигурации командой `slapcat -n 0` и данных командой
`slapcat -n 1` в каталог с ограниченным доступом.
