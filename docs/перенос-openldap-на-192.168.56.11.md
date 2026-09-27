# Перенос OpenLDAP на общий Ubuntu resource server

## Итоговая схема

После миграции используются две серверные VM:

- `192.168.56.11` — OpenLDAP, PostgreSQL, Grafana, демонстрационный ресурс и Nginx mTLS gateway;
- `192.168.56.13` — Vault.

Windows остаётся рабочей станцией с frontend, backend, OPA и Enrollment
Station. Имя `ldap.corp.test` на Windows и на resource server должно
разрешаться в `192.168.56.11`.

Backend продолжает использовать `ldaps://ldap.corp.test:636` и проверяет
сертификат именно для DNS-имени `ldap.corp.test`. Менять LDAP URL или секреты
в `backend/.env` при таком переносе не требуется.

## Что было перенесено

С `192.168.56.12` были экспортированы и восстановлены:

- динамическая конфигурация `cn=config`, включая ACL;
- каталог `dc=corp,dc=test` с пользователями, группами и ограниченной
  служебной записью `pm-ldap-manager`;
- публичный LDAP CA, серверный сертификат и соответствующий закрытый ключ.

Закрытый ключ LDAP CA в рабочий архив не входил. Поэтому сохранён прежний
серверный сертификат, проверяемый по DNS-имени. Его SAN содержит
`DNS:ldap.corp.test`, что соответствует подключению backend. Для последующего
перевыпуска сертификата на новый IP нужен офлайн-ключ LDAP CA либо плановая
замена LDAP CA с установкой нового публичного CA на backend.

## Повторяемая процедура

На исходном LDAP-сервере создайте проверенный архив:

```bash
sudo /usr/local/sbin/password-manager-openldap-backup
```

Передайте последний `openldap-*.tar.gz` на `192.168.56.11` через защищённый
административный канал и запустите восстановление, указав фактический SHA-256:

```bash
sudo env EXPECTED_SHA256=<SHA256_АРХИВА> TARGET_IP=192.168.56.11 bash /media/sf_Diplom/ldap/restore-openldap-migration.sh /путь/к/openldap-migration.tar.gz
```

На Windows из PowerShell от имени администратора переключите системное имя:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\operations\set-ldap-host.ps1 -Address 192.168.56.11
```

Сценарий сначала сохраняет исходный `hosts` в
`C:\Users\X\Diplom\.backups\windows-hosts`, атомарно меняет запись и очищает
DNS-кеш.

Установите ежедневное резервное копирование и изолированный restore-test на
новой VM:

```bash
sudo env LDAP_IP=192.168.56.11 bash /media/sf_Diplom/ldap/install-openldap-maintenance.sh
```

После успешной проверки выведите старый LDAP из эксплуатации:

```bash
sudo bash /путь/к/ldap/retire-old-ldap-server.sh
```

Сценарий проверяет новый LDAPS, создаёт последний архив, останавливает и
отключает `slapd` и старый maintenance timer. Пакет и резервная копия остаются
на старой VM для контролируемого отката; VM можно выключить.

## Проверка

На Windows:

```powershell
Resolve-DnsName ldap.corp.test; Test-NetConnection ldap.corp.test -Port 636
```

```powershell
Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:preflight
```

```powershell
Set-Location C:\Users\X\Diplom\backend; npm.cmd run test:admin-users-read
```

Ожидается адрес `192.168.56.11`, успешный OpenLDAP check и список `admin1`,
`approver1`, `ivanov`, `petrov`. После отключения `slapd` на
`192.168.56.12` эти проверки должны оставаться успешными.

На новой VM:

```bash
sudo systemctl is-active slapd && sudo ss -lntp | grep ':636' && sudo systemctl is-active password-manager-openldap-maintenance.timer
```

Порт `389` не должен слушаться.

## Откат

До подтверждения стабильной работы не удаляйте последний архив на старой VM.
Для временного отката остановите backend, верните запись `ldap.corp.test` на
`192.168.56.12`, включите там `slapd`, а затем синхронизируйте актуальный
пароль `pm-ldap-manager` с Vault. Простого переключения IP недостаточно:
backend уже мог ротировать пароль служебной записи на новом LDAP.
