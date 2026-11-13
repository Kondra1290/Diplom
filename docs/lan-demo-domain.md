# Доступ к Password Manager по тестовому LAN-домену

## Назначение

Сценарий позволяет открыть проект с другого физического компьютера или
виртуальной машины в одной локальной сети без предоставления исходников проекта.
Для демонстрации используется зарезервированный тестовый домен
`diplom.demo.test`, один серверный сертификат и существующий CA проекта.

Контуры остаются разделены портами:

| Адрес | Назначение |
| --- | --- |
| `https://diplom.demo.test:5173` | начальная страница входа |
| `https://diplom.demo.test:3000` | пользовательский mTLS и backend |
| `https://diplom.demo.test:3001` | браузерный портал с защищённой сессией |
| `https://diplom.demo.test:3443` | одноразовая регистрация |
| `https://diplom.demo.test:3445` | mTLS доверенного рабочего места |

Порты OPA, Vault, LDAP и PostgreSQL открывать в пользовательскую LAN не нужно.

## Требования

- сервер и клиент находятся в одной маршрутизируемой LAN;
- LAN-интерфейс Windows имеет профиль `Private`;
- серверу назначен постоянный адрес или DHCP reservation;
- на Windows-клиенте присутствует TPM 2.0;
- для аппаратного токена установлен его CSP/KSP;
- Wi-Fi client isolation отключён;
- время на устройствах синхронизировано.

Полная автономная регистрация доверенного рабочего места сейчас реализована для
Windows. Linux-клиентский скрипт ниже настраивает DNS и доверие к CA, однако
первоначальная регистрация доверенного Linux-устройства пока остаётся отдельным
этапом.

## Настройка сервера

Все команды выполняются из корня проекта. Сначала посмотреть план без изменений:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\operations\configure-lan-demo-domain.ps1" -Domain "diplom.demo.test" -ServerAddress "192.168.1.11"
```

Применить настройки, добавить локальную запись `hosts`, импортировать CA для
текущего пользователя и создать правила Windows Firewall только для профиля
`Private` и источника `LocalSubnet`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\operations\configure-lan-demo-domain.ps1" -Domain "diplom.demo.test" -ServerAddress "192.168.1.11" -ConfigureFirewall -ConfigureLocalClient -Apply
```

Если конфигурация домена уже применена без административных прав, системные
шаги выполняются отдельно из PowerShell **от имени администратора**. Эти
команды не перевыпускают серверный сертификат:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\operations\configure-lan-demo-firewall.ps1"
```

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\operations\configure-lan-demo-client.ps1" -Domain "diplom.demo.test" -ServerAddress "192.168.1.11" -CaCertificatePath ".\backend\certs\ca-cert.pem" -ExpectedCaSha256 "1685104674AF6D11B5C0D9D8F3FC615F61366999AC607DE8DC6E307283DBEAD0"
```

Скрипт выполняет следующие действия:

1. проверяет адрес и имя;
2. выпускает новый серверный сертификат существующим CA и существующим серверным
   ключом;
3. добавляет `DNS:diplom.demo.test` и LAN IP в SAN, сохраняя `localhost`,
   `127.0.0.1` и `192.168.56.1`;
4. обновляет только сетевые параметры `backend/.env` и `frontend/.env.local`;
5. создаёт резервную копию в `.backups/lan-demo-domain/<дата-время>`;
6. создаёт публичный комплект `lan-demo-client-kit` без закрытых ключей;
7. при указанных ключах создаёт ограниченные правила Firewall и настраивает
   сервер как клиент этого домена.

После применения перезапустить проект:

```powershell
.\project.ps1 Restart
```

## Подготовка Windows-клиента или Windows-ВМ

Передать каталог `lan-demo-client-kit` по доверенному каналу. Сверить показанный
сервером SHA-256 CA и выполнить повышенную PowerShell одной строкой, подставив
значение `caSha256` из `client-config.json`:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\configure-lan-demo-client.ps1" -Domain "diplom.demo.test" -ServerAddress "192.168.1.11" -CaCertificatePath ".\server-ca.cer" -ExpectedCaSha256 "<CA_SHA256>"
```

Скрипт сохраняет резервную копию `hosts` в
`%ProgramData%\PasswordManager\backups`, добавляет только одну маркированную
запись и импортирует CA в `Cert:\CurrentUser\Root` после проверки SHA-256.

Проверка сети:

```powershell
Resolve-DnsName diplom.demo.test; Test-NetConnection diplom.demo.test -Port 5173; Test-NetConnection diplom.demo.test -Port 3445; curl.exe --cacert ".\server-ca.cer" "https://diplom.demo.test:5173/"
```

## Подготовка Linux-клиента или Linux-ВМ

Передать тот же комплект и выполнить:

```bash
chmod 700 ./configure-lan-demo-client.sh && sudo ./configure-lan-demo-client.sh diplom.demo.test 192.168.1.11 ./server-ca.cer '<CA_SHA256>'
```

Скрипт создаёт резервную копию `/etc/hosts`, добавляет имя и устанавливает CA
через `update-ca-certificates` либо `update-ca-trust`.

Проверка:

```bash
getent ahostsv4 diplom.demo.test && curl --cacert ./server-ca.cer https://diplom.demo.test:5173/
```

## Регистрация доверенного рабочего места

Новый пакет доверенного рабочего места нужно скачать после перехода сервера на
домен: в пакет попадут адреса `diplom.demo.test:3443` и `diplom.demo.test:3445`.
Старый пакет, содержащий `192.168.56.1`, использовать на физическом LAN-клиенте
не следует.

На Windows-клиенте после согласования заявки распаковать новый ZIP и выполнить:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\Enroll-TrustedWorkstation.ps1"
```

После установки проверить локальный агент:

```powershell
Invoke-RestMethod -Method Get -Uri "http://127.0.0.1:3446/health"
```

Программный сертификат пользователя выпускается уже на этом рабочем месте.
Аппаратный токен должен быть физически подключён к клиенту.

## Включение обязательной проверки рабочего места

Сначала зарегистрировать и проверить хотя бы одно рабочее место. После этого на
сервере выполнить:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\operations\configure-trusted-device-mtls.ps1" -PublicHost "diplom.demo.test" -RequireTrustedDevice; .\project.ps1 Restart
```

До этого момента `TRUSTED_DEVICE_AUTH_REQUIRED=false` оставляет возможность
прямого пользовательского mTLS-входа для первоначальной регистрации. Для
итоговой демонстрации режим должен быть включён.

## Проверка полного входа

1. На доверенном клиенте открыть `https://diplom.demo.test:5173`.
2. Нажать кнопку входа.
3. Локальный агент предъявит сертификат рабочего места.
4. Выбрать пользовательский программный сертификат или аппаратный токен.
5. Убедиться, что браузер перешёл на `https://diplom.demo.test:3001/ldap/...`.
6. Проверить события `TRUSTED_DEVICE_GRANT_ISSUED`,
   `TRUSTED_DEVICE_AUTH_SUCCEEDED` и `USER_LOGIN_SUCCEEDED` в аудите.

## Ограничения безопасности

- стенд предназначен только для доверенной локальной сети;
- правила Firewall не должны включаться для профиля `Public`;
- серверный CA нельзя передавать вместе с его закрытым ключом;
- каталог `lan-demo-client-kit` содержит только публичный CA и скрипты;
- `TPM_DECLARED` пока не является серверно проверяемой EK/AK attestation;
- доступ из интернета и проброс портов на маршрутизаторе не поддерживаются;
- объединение всех контуров на одном порту `443` потребует отдельного reverse
  proxy с корректной передачей mTLS-идентичности и не рекомендуется для текущей
  демонстрационной версии.

## Откат

Серверные файлы до изменения находятся в последнем каталоге:

```text
.backups/lan-demo-domain/<дата-время>
```

Там сохраняются `backend.env`, `frontend.env.local`, `server-cert.pem` и
`server.csr`. Резервная копия клиентского `hosts` выводится самим клиентским
скриптом. Правила Firewall имеют группу `Password Manager LAN Demo` и отдельные
имена для каждого порта.
