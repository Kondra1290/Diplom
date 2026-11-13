# Проверка автономной установки программного сертификата admin2

Целевой Windows-компьютер не должен иметь доступ к репозиторию проекта. На него
передаются только подписанный ZIP регистрации рабочего места (если оно ещё не
зарегистрировано) и автономный одноразовый `.cmd` выпуска сертификата.

## Предварительные условия

- `admin2` существует в OpenLDAP;
- у `admin2` нет действующего аппаратного токена или программного сертификата;
- сервер доступен с целевого компьютера по HTTPS-портам `3443`, `3445` и `3001`;
- имя или IP сервера присутствует в SAN серверного сертификата;
- выбранное рабочее место зарегистрировано в том же Windows-профиле, где будет
  запущен установщик `admin2`.

## Подготовка сервера

Команды выполняются администратором в повышенной PowerShell на сервере проекта.

```powershell
Set-Location 'C:\Users\X\Diplom'
```

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File '.\database\apply-schema.ps1'
```

Для установки на другом компьютере замените адрес на доступное целевому ПК имя
или IP сервера:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File '.\operations\set-enrollment-agent-configuration.ps1' -Port 3443 -PublicUrl 'https://192.168.56.1:3443'
```

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File '.\operations\configure-trusted-device-mtls.ps1' -PublicHost '192.168.56.1'
```

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File '.\project.ps1' Restart
```

## Регистрация рабочего места без репозитория

Если нужное рабочее место уже имеет статус `ACTIVE`, этот раздел пропускается.
Иначе администратор создаёт заявку в разделе «Добавление доверенного рабочего
места», отдельный согласующий одобряет её, а автор скачивает автономный ZIP и
передаёт его пользователю вместе с показанным интерфейсом SHA-256.

На целевом компьютере пользователь проверяет SHA-256 последнего пакета:

```powershell
$zip=Get-ChildItem "$env:USERPROFILE\Downloads" -Filter 'trusted-workstation-*.zip' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $zip) { throw 'Пакет регистрации не найден' }; Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256
```

После совпадения SHA-256 пакет распаковывается во временный каталог и запускается:

```powershell
$zip=Get-ChildItem "$env:USERPROFILE\Downloads" -Filter 'trusted-workstation-*.zip' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $zip) { throw 'Пакет регистрации не найден' }; $target=Join-Path $env:TEMP ("pam-workstation-"+[Guid]::NewGuid().ToString('N')); Expand-Archive -LiteralPath $zip.FullName -DestinationPath $target; powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $target 'Enroll-TrustedWorkstation.ps1')
```

Проверка локального агента:

```powershell
Invoke-RestMethod -Method Get -Uri 'http://127.0.0.1:3446/health'
```

Проверка сертификата рабочего места в текущем Windows-профиле:

```powershell
Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey -and $_.Subject -match '\.pam-device\.corp\.test' } | Format-Table Subject,SerialNumber,Thumbprint,NotAfter
```

## Выпуск автономного установщика admin2

Администратор открывает «Управление клиентской аутентификацией», выбирает
«Программные сертификаты» и в блоке «Одноразовый защищённый
выпуск · Windows» указывает `admin2`, активное рабочее место и срок действия.
После нажатия «Скачать одноразовый файл установки» интерфейс показывает SHA-256.

Администратор передаёт `.cmd` и SHA-256 на выбранное рабочее место по разным
защищённым каналам. Билет действует 15 минут и привязан к TPM-ключу выбранного
рабочего места.

Пользователь проверяет SHA-256 последнего установщика:

```powershell
$installer=Get-ChildItem "$env:USERPROFILE\Downloads" -Filter '*admin2*.cmd' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $installer) { throw 'Установщик admin2 не найден' }; Get-FileHash -LiteralPath $installer.FullName -Algorithm SHA256
```

После совпадения SHA-256 пользователь запускает его без исходников проекта:

```powershell
$installer=Get-ChildItem "$env:USERPROFILE\Downloads" -Filter '*admin2*.cmd' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $installer) { throw 'Установщик admin2 не найден' }; & $installer.FullName
```

Установщик требует готовый TPM 2.0, создаёт отдельный RSA-ключ `admin2` в
`Microsoft Platform Crypto Provider`, проверяет запрет экспорта, отправляет
только CSR, устанавливает сертификат, повторно проверяет TPM-провайдер,
подтверждает владение ключом и удаляет себя. Переносимого PFX не создаётся.

## Проверка результата

```powershell
Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match '(?:^|,\s*)CN=admin2(?:,|$)' -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1 Subject,Issuer,SerialNumber,Thumbprint,HasPrivateKey,NotAfter | Format-List
```

Проверка, что сертификат действительно связан с Windows TPM-провайдером:

```powershell
$certificate=Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match '(?:^|,\s*)CN=admin2(?:,|$)' -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1; if (-not $certificate) { throw 'Сертификат admin2 не найден' }; $rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate); try { if ($rsa -isnot [Security.Cryptography.RSACng]) { throw 'Закрытый ключ не является CNG-ключом' }; [pscustomobject]@{ Provider=$rsa.Key.Provider.Provider; ExportPolicy=$rsa.Key.ExportPolicy; KeyName=$rsa.Key.KeyName } | Format-List; if ($rsa.Key.Provider.Provider -ne 'Microsoft Platform Crypto Provider') { throw 'Сертификат не использует TPM-провайдер' } } finally { $rsa.Dispose() }
```

В строке `Provider` должно быть `Microsoft Platform Crypto Provider`, а
`ExportPolicy` не должен содержать `AllowExport` или `AllowPlaintextExport`.

В административном интерфейсе заявка должна иметь статус `COMPLETED`, а журнал
аудита — события `SOFTWARE_CERTIFICATE_ENROLLMENT_CREATED`,
`SOFTWARE_CERTIFICATE_ENROLLMENT_CLAIMED`,
`SOFTWARE_CERTIFICATE_ENROLLMENT_ISSUED` и
`SOFTWARE_CERTIFICATE_ENROLLMENT_COMPLETED`.

После полного перезапуска браузера пользователь нажимает «Войти», локальный
агент показывает разрешённые сертификаты, и пользователь выбирает `admin2`.
Логин и пароль PAM не вводятся: личность определяется из `CN=admin2`, затем
backend запрашивает группы и атрибуты в OpenLDAP.

## Ограничение Windows-профиля

Текущая реализация хранит сертификат рабочего места и локальный агент в
`CurrentUser`. Если рабочее место регистрировал другой Windows-пользователь,
установщик `admin2` не найдёт TPM-ключ. В этом случае рабочее место регистрируется
отдельным автономным ZIP в нужном Windows-профиле; копировать или экспортировать
TPM-ключ нельзя.

## Граница текущей защиты

В административном интерфейсе завершённая заявка получает
`keyProtection=WINDOWS_TPM` и `keyAttestationLevel=TPM_DECLARED`. Это фиксирует
проверки официального установщика и доказательство владения ключом, но ещё не
является серверной EK/AK-аттестацией TPM. До реализации attestation не следует
считать механизм защищённым от специально изменённого клиента, который соврёт
в поле декларации. От обычного экспорта или копирования закрытого ключа,
созданного штатным установщиком, TPM-провайдер защищает уже сейчас.
