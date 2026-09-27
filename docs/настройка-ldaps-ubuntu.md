# Настройка LDAPS на Ubuntu VM

Цель: backend подключается к OpenLDAP только через
`ldaps://ldap.corp.test:636` (`192.168.56.11`), проверяет сертификат сервера и получает
пользователя по `uid` из CN клиентского сертификата.

## 1. Проверка Ubuntu VM

В консоли Ubuntu:

```bash
ip -4 address show
hostname
sudo systemctl status slapd --no-pager
sudo ss -lntp | grep -E ':(389|636)\b' || true
```

У интерфейса Ubuntu resource server должен быть адрес `192.168.56.11/24`.

Установите необходимые утилиты:

```bash
sudo apt update
sudo apt install -y openssl ldap-utils
```

## 2. Передача скрипта с Windows

Файл на Windows:

```text
C:\Users\X\Diplom\ldap\configure-ldaps.sh
```

Предпочтительный способ — общая папка или общий буфер обмена гипервизора.
Скопируйте файл в Ubuntu, например в `/root/configure-ldaps.sh`.

Если общей папки нет, временно запустите на Windows из PowerShell:

```powershell
Set-Location C:\Users\X\Diplom
py -m http.server 8000 --bind 192.168.56.1
```

В Ubuntu:

```bash
cd /root
wget http://192.168.56.1:8000/ldap/configure-ldaps.sh
chmod 700 /root/configure-ldaps.sh
```

После загрузки остановите временный HTTP-сервер на Windows комбинацией
`Ctrl+C`.

## 3. Настройка сертификатов и slapd

В Ubuntu:

```bash
sudo bash /root/configure-ldaps.sh
```

Скрипт:

1. создаст локальный LDAP CA;
2. выпустит серверный сертификат для `ldap.corp.test` и `192.168.56.11`;
3. сохранит ключи в `/etc/ldap/tls`;
4. установит владельца `openldap`;
5. добавит TLS-пути в `cn=config`;
6. включит `ldapi:///` и `ldaps:///`;
7. отключит сетевой незашифрованный LDAP на порту 389;
8. перезапустит `slapd`;
9. выполнит тестовый поиск `uid=ivanov` через LDAPS.

Ожидаемый результат:

```text
LISTEN ... :636
uid: ivanov
cn: Ivan Ivanov
```

Если включён UFW:

```bash
sudo ufw status
sudo ufw allow from 192.168.56.0/24 to any port 636 proto tcp
```

## 4. Передача только публичного CA на Windows

Не копируйте `ca.key` или `slapd.key`. Backend нужен только публичный
`ca.crt`.

В Ubuntu:

```bash
sudo install -d -m 0755 /tmp/ldap-ca-export
sudo install -m 0644 /etc/ldap/tls/ca.crt /tmp/ldap-ca-export/ca.crt
cd /tmp/ldap-ca-export
python3 -m http.server 8001 --bind 192.168.56.11
```

На Windows в новом PowerShell:

```powershell
$caDownload = Join-Path $env:TEMP 'ldap-ca-cert.pem'
Invoke-WebRequest `
  -Uri http://192.168.56.11:8001/ca.crt `
  -OutFile $caDownload

Set-Location C:\Users\X\Diplom
.\ldap\install-ca.ps1 -CaCertificatePath $caDownload
```

`install-ca.ps1` сначала создаёт резервную копию:

```text
backend\.env.backup-YYYYMMDD-HHMMSS
```

Затем он:

- проверяет, что файл является CA в PEM-формате;
- устанавливает его как `backend/certs/ldap-ca-cert.pem`;
- переключает `backend/.env` на `ldaps://ldap.corp.test:636`;
- задаёт `LDAP_TLS_SERVER_NAME=ldap.corp.test`.

После скачивания остановите HTTP-сервер в Ubuntu комбинацией `Ctrl+C`:

```bash
sudo rm -rf /tmp/ldap-ca-export
```

## 5. Перезапуск backend

Остановите старый backend комбинацией `Ctrl+C`, затем:

```powershell
Set-Location C:\Users\X\Diplom\backend
npm.cmd run start:dev
```

Проверьте порт:

```powershell
Test-NetConnection 192.168.56.11 -Port 636
```

После запроса через frontend в PostgreSQL должны появиться события:

```text
ACCESS_REQUEST_CREATED
LDAP_IDENTITY_RESOLVED
OPA_ALLOW
VAULT_READ_SUCCESS
SESSION_OPENED
```

## Диагностика ошибок slapd

В Ubuntu:

```bash
sudo journalctl -u slapd -n 100 --no-pager
sudo slaptest -u
sudo ss -lntp | grep ':636'
sudo env LDAPTLS_CACERT=/etc/ldap/tls/ca.crt ldapsearch \
  -x \
-H ldaps://ldap.corp.test:636 \
  -b 'dc=corp,dc=test' \
  '(uid=ivanov)' \
  uid cn
```
