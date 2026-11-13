# Проверка TPM-защищённого программного сертификата пользователя

## 1. Цель проверки

Инструкция проверяет полный сценарий выпуска программного сертификата для
пользователя `admin2` на выбранном доверенном Windows-рабочем месте:

1. backend принимает заявку только для активного доверенного места с TPM;
2. одноразовый установщик работает без исходников проекта;
3. закрытый ключ `admin2` создаётся внутри TPM выбранной машины;
4. на сервер передаётся только CSR, а не закрытый ключ;
5. сертификат связан с `Microsoft Platform Crypto Provider`;
6. закрытый ключ нельзя экспортировать в PFX штатными средствами Windows;
7. повторное использование установщика отклоняется;
8. вход выполняется по сертификату без ввода логина и пароля;
9. после отзыва можно выпустить новый сертификат на другом доверенном месте.

Основной сквозной сценарий описан для Windows. Backend и пользовательский
установщик Linux реализованы, но автономная первоначальная регистрация самого
доверенного Linux-места пока не завершена. Проверка Linux приведена в отдельном
разделе и предполагает, что Linux-устройство уже имеет статус `ACTIVE`.

## 2. Ожидаемая схема

В испытании участвуют две разные пары «сертификат — TPM-ключ»:

- сертификат доверенного рабочего места подтверждает, на какой машине запущен
  одноразовый установщик;
- пользовательский сертификат `admin2` создаётся установщиком отдельно и
  используется для последующего входа пользователя.

Выбор машины при выпуске определяет место создания конкретного ключа, но не
создаёт постоянной логической привязки пользователя к машине. Для переноса
доступа сертификат отзывается, после чего выпускается новый на другом активном
доверенном месте.

## 3. Требования

### 3.1. Сервер проекта

- проект находится в `C:\Users\X\Diplom`;
- PostgreSQL, OpenLDAP, Vault и OPA настроены;
- в OpenLDAP существуют `admin1`, `admin2` и отдельный согласующий;
- у `admin1` есть действующий административный клиентский сертификат;
- порты `3000`, `3001`, `3443`, `3445` и `5173` доступны целевой машине;
- адрес сервера присутствует в SAN его HTTPS-сертификата;
- миграция `074-tpm-protected-software-certificates.sql` ещё не изменялась после
  применения.

### 3.2. Целевое Windows-рабочее место

- Windows 10/11 или Windows Server с доступным TPM 2.0;
- TPM включён и подготовлен;
- PowerShell 5.1 или новее;
- выбранное рабочее место зарегистрировано в том же Windows-профиле, где будет
  установлен сертификат `admin2`;
- целевая машина не обязана иметь Git, Node.js, репозиторий проекта или доступ к
  серверной файловой системе.

Проверить TPM на целевой машине:

```powershell
Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated,ManufacturerIdTxt | Format-List
```

Ожидается `TpmPresent=True` и `TpmReady=True`.

Проверить наличие Windows TPM-провайдера:

```powershell
certutil.exe -csplist | Select-String -SimpleMatch 'Microsoft Platform Crypto Provider'
```

## 4. Автоматическая проверка исходного кода

Эти команды выполняются на сервере или машине разработчика. Они проверяют
протокол, допустимые TPM-провайдеры, генерацию установщиков и отключение PFX,
но не заменяют испытание на реальном TPM.

Перейти в backend и запустить все unit-тесты:

```powershell
Set-Location 'C:\Users\X\Diplom\backend'; node '.\node_modules\jest\bin\jest.js' --runInBand
```

Ожидаемый результат: все наборы тестов и все тесты завершились с `passed`.

Собрать backend:

```powershell
Set-Location 'C:\Users\X\Diplom\backend'; node '.\node_modules\@nestjs\cli\bin\nest.js' build
```

Собрать frontend:

```powershell
Set-Location 'C:\Users\X\Diplom\frontend'; node '.\node_modules\typescript\bin\tsc' -b; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; node '.\node_modules\vite\bin\vite.js' build
```

Проверить синтаксис Windows-установщика:

```powershell
$errors=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('C:\Users\X\Diplom\operations\software-certificate-enrollment.ps1',[ref]$null,[ref]$errors); if ($errors.Count -gt 0) { $errors | ForEach-Object { $_.ToString() }; exit 1 }; Write-Host 'PowerShell syntax OK'
```

Проверить синтаксис Linux-установщика, если установлен Git for Windows:

```powershell
& 'C:\Program Files\Git\bin\bash.exe' -n 'C:\Users\X\Diplom\operations\software-certificate-enrollment.sh'; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; Write-Host 'Bash syntax OK'
```

## 5. Подготовка сервера

Все команды этого раздела выполняются в повышенной PowerShell на сервере.

Применить миграции:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Users\X\Diplom\database\apply-schema.ps1'
```

В выводе должна присутствовать строка `Applying migration:
074-tpm-protected-software-certificates` либо `Migration already applied:
074-tpm-protected-software-certificates`.

Если целевое рабочее место — другой компьютер, настроить публичный адрес службы
регистрации, заменив `192.168.56.1` на адрес или DNS-имя сервера:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Users\X\Diplom\operations\set-enrollment-agent-configuration.ps1' -Port 3443 -PublicUrl 'https://192.168.56.1:3443'
```

Настроить контур доверенных рабочих мест для того же адреса:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Users\X\Diplom\operations\configure-trusted-device-mtls.ps1' -PublicHost '192.168.56.1'
```

Перезапустить проект:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Users\X\Diplom\project.ps1' Restart
```

Проверить состояние сервисов:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Users\X\Diplom\project.ps1' Status
```

Ожидается `All service ports are available.`

Проверить HTTPS-интерфейс регистрации:

```powershell
curl.exe --fail --silent --show-error --cacert 'C:\Users\X\Diplom\backend\certs\ca-cert.pem' 'https://localhost:3443/health'
```

## 6. Подготовка доверенного Windows-рабочего места

### 6.1. Если рабочее место уже зарегистрировано

На целевом компьютере проверить локальный агент:

```powershell
Invoke-RestMethod -Method Get -Uri 'http://127.0.0.1:3446/health'
```

Найти сертификат рабочего места:

```powershell
Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey -and $_.Subject -match '\.pam-device\.corp\.test' -and $_.NotAfter -gt (Get-Date) } | Format-Table Subject,SerialNumber,Thumbprint,NotAfter
```

Проверить, что его ключ находится в TPM-провайдере:

```powershell
$certificate=Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey -and $_.Subject -match '\.pam-device\.corp\.test' -and $_.NotAfter -gt (Get-Date) } | Select-Object -First 1; if (-not $certificate) { throw 'Сертификат рабочего места не найден' }; $rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate); try { if ($rsa -isnot [Security.Cryptography.RSACng]) { throw 'Ключ рабочего места не является CNG-ключом' }; [pscustomobject]@{ Provider=$rsa.Key.Provider.Provider; ExportPolicy=$rsa.Key.ExportPolicy; KeyName=$rsa.Key.KeyName } | Format-List; if ($rsa.Key.Provider.Provider -ne 'Microsoft Platform Crypto Provider') { throw 'Ключ рабочего места создан не в TPM' } } finally { $rsa.Dispose() }
```

В административном интерфейсе рабочее место должно иметь:

- состояние `ACTIVE`;
- платформу `WINDOWS`;
- уровень `TPM_DECLARED` или `TPM_ATTESTED`.

### 6.2. Если рабочего места ещё нет

1. Войти как `admin1` через `https://<сервер>:5173`.
2. Открыть административную консоль.
3. В разделе «Добавление доверенного рабочего места» указать название машины,
   срок сертификата, обоснование и при необходимости инвентарный номер.
4. Нажать «Создать заявку».
5. В отдельной сессии войти под согласующим и нажать «Согласовать». Автор заявки
   не может согласовать её самостоятельно.
6. Снова войти как `admin1` и нажать «Скачать пакет регистрации».
7. Записать SHA-256, показанный интерфейсом, и передать ZIP на целевую машину по
   доверенному каналу.

На целевой машине найти последний ZIP и вычислить его SHA-256:

```powershell
$zip=Get-ChildItem "$env:USERPROFILE\Downloads" -Filter 'trusted-workstation-*.zip' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $zip) { throw 'Пакет регистрации не найден' }; Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256
```

Хеш должен совпасть со значением в интерфейсе. Распаковать и запустить пакет:

```powershell
$zip=Get-ChildItem "$env:USERPROFILE\Downloads" -Filter 'trusted-workstation-*.zip' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $zip) { throw 'Пакет регистрации не найден' }; $target=Join-Path $env:TEMP ("pam-workstation-"+[Guid]::NewGuid().ToString('N')); Expand-Archive -LiteralPath $zip.FullName -DestinationPath $target; powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $target 'Enroll-TrustedWorkstation.ps1')
```

После выполнения повторить проверки из раздела 6.1. Заявка регистрации должна
получить состояние `COMPLETED`, а рабочее место — `ACTIVE`.

## 7. Проверка возможности выпуска для admin2

В административном интерфейсе открыть «Управление клиентской аутентификацией» →
«Программные сертификаты».

Перед выпуском убедиться, что:

- у `admin2` нет зарегистрированного аппаратного токена;
- у `admin2` нет действующего программного сертификата;
- если старый сертификат присутствует, он имеет состояние `REVOKED`;
- в списке рабочих мест есть подготовленная машина.

Если у пользователя есть действующий сертификат, нажать «Отозвать». Если у него
зарегистрирован аппаратный токен, программный сертификат штатно не выпускается:
это предусмотренное ограничение модели «один действующий идентификатор».

## 8. Создание одноразового установщика

В блоке «Одноразовый защищённый выпуск · TPM 2.0»:

1. выбрать пользователя `admin2`;
2. выбрать подготовленное доверенное рабочее место;
3. указать срок от 30 до 825 дней;
4. нажать «Скачать одноразовый файл установки»;
5. сохранить показанный интерфейсом SHA-256 отдельно от файла.

Для Windows будет скачан файл `certificate-installation-admin2.cmd`. Билет
действует 15 минут. Если время истекло, старый файл нужно удалить и сформировать
новую заявку.

Перед передачей убедиться, что файл не содержит закрытого ключа:

```powershell
$installer=Get-ChildItem "$env:USERPROFILE\Downloads" -Filter '*admin2*.cmd' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $installer) { throw 'Установщик admin2 не найден' }; if (Select-String -LiteralPath $installer.FullName -Pattern 'BEGIN PRIVATE KEY|BEGIN RSA PRIVATE KEY|BEGIN TSS2 PRIVATE KEY' -Quiet) { throw 'В установщике обнаружен закрытый ключ' }; Write-Host 'Закрытого ключа в установщике нет'
```

Передать `.cmd` на выбранное рабочее место и сверить SHA-256:

```powershell
$installer=Get-ChildItem "$env:USERPROFILE\Downloads" -Filter '*admin2*.cmd' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $installer) { throw 'Установщик admin2 не найден' }; Get-FileHash -LiteralPath $installer.FullName -Algorithm SHA256
```

## 9. Запуск на выбранном рабочем месте

Для отдельной проверки одноразовости перед первым запуском создать контрольную
копию установщика:

```powershell
$installer=Get-ChildItem "$env:USERPROFILE\Downloads" -Filter '*admin2*.cmd' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $installer) { throw 'Установщик admin2 не найден' }; Copy-Item -LiteralPath $installer.FullName -Destination "$env:TEMP\admin2-replay-test.cmd" -Force
```

Запустить исходный установщик в том же Windows-профиле, где зарегистрировано
доверенное рабочее место:

```powershell
$installer=Get-ChildItem "$env:USERPROFILE\Downloads" -Filter '*admin2*.cmd' | Sort-Object LastWriteTime -Descending | Select-Object -First 1; if (-not $installer) { throw 'Установщик admin2 не найден' }; & $installer.FullName; if ($LASTEXITCODE -ne 0) { throw "Установщик завершился с кодом $LASTEXITCODE" }
```

Ожидаемый вывод содержит серийный номер установленного сертификата. При успехе
исходный `.cmd` удаляет себя. В административном интерфейсе заявка должна пройти
состояния `READY` → `CLAIMED` → `CERTIFICATE_ISSUED` → `COMPLETED`.

## 10. Проверка установленного сертификата и TPM-ключа

Найти последний сертификат `admin2`:

```powershell
Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match '(?:^|,\s*)CN=admin2(?:,|$)' -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1 Subject,Issuer,SerialNumber,Thumbprint,HasPrivateKey,NotAfter | Format-List
```

Проверить TPM-провайдер и политику экспорта:

```powershell
$certificate=Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match '(?:^|,\s*)CN=admin2(?:,|$)' -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1; if (-not $certificate) { throw 'Сертификат admin2 не найден' }; $rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate); try { if ($rsa -isnot [Security.Cryptography.RSACng]) { throw 'Закрытый ключ не является CNG-ключом' }; $forbidden=[Security.Cryptography.CngExportPolicies]::AllowExport -bor [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport; [pscustomobject]@{ Provider=$rsa.Key.Provider.Provider; ExportPolicy=$rsa.Key.ExportPolicy; KeyName=$rsa.Key.KeyName; KeySize=$rsa.KeySize } | Format-List; if ($rsa.Key.Provider.Provider -ne 'Microsoft Platform Crypto Provider') { throw 'Используется не TPM-провайдер' }; if (($rsa.Key.ExportPolicy -band $forbidden) -ne 0) { throw 'Политика разрешает экспорт ключа' }; Write-Host 'TPM-провайдер и запрет экспорта подтверждены' } finally { $rsa.Dispose() }
```

Ожидается:

- `Provider: Microsoft Platform Crypto Provider`;
- `ExportPolicy` не содержит `AllowExport` и `AllowPlaintextExport`;
- `KeySize: 2048`;
- команда завершается сообщением о подтверждённом TPM-провайдере.

Проверить, что приватный blob нельзя получить через CNG:

```powershell
$certificate=Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match '(?:^|,\s*)CN=admin2(?:,|$)' -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1; if (-not $certificate) { throw 'Сертификат admin2 не найден' }; $rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate); $exportSucceeded=$false; try { [void]$rsa.Key.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob); $exportSucceeded=$true } catch [Security.Cryptography.CryptographicException] { Write-Host 'Ожидаемый отказ CNG: закрытый ключ не экспортируется' } finally { $rsa.Dispose() }; if ($exportSucceeded) { throw 'ОШИБКА: TPM-ключ удалось экспортировать' }
```

Проверить штатный экспорт PFX:

```powershell
$certificate=Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -match '(?:^|,\s*)CN=admin2(?:,|$)' -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1; if (-not $certificate) { throw 'Сертификат admin2 не найден' }; $path=Join-Path $env:TEMP 'admin2-export-test.pfx'; $password=ConvertTo-SecureString 'Temporary-Test-Password-42!' -AsPlainText -Force; $exportSucceeded=$false; try { Export-PfxCertificate -Cert $certificate -FilePath $path -Password $password -ErrorAction Stop | Out-Null; $exportSucceeded=$true } catch { Write-Host "Ожидаемый отказ Export-PfxCertificate: $($_.Exception.Message)" } finally { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }; if ($exportSucceeded) { throw 'ОШИБКА: закрытый ключ удалось экспортировать в PFX' }
```

Успешным результатом является отказ обеих попыток экспорта.

## 11. Проверка одноразовости

Запустить сохранённую контрольную копию использованного установщика:

```powershell
& "$env:TEMP\admin2-replay-test.cmd"; if ($LASTEXITCODE -eq 0) { throw 'ОШИБКА: повторный запуск одноразового билета был принят' } else { Write-Host "Повторный запуск ожидаемо отклонён, код $LASTEXITCODE" }
```

Ожидается ошибка о том, что одноразовый файл уже использован или заявка изменила
состояние. После проверки удалить оставшуюся копию:

```powershell
Remove-Item -LiteralPath "$env:TEMP\admin2-replay-test.cmd" -Force -ErrorAction SilentlyContinue
```

## 12. Проверка входа admin2

1. Полностью закрыть все окна браузера, чтобы сбросить старый выбор сертификата.
2. Открыть `https://<сервер>:5173`.
3. Нажать «Войти».
4. Локальный агент сначала предъявит сертификат доверенного рабочего места.
5. В списке пользовательских сертификатов выбрать сертификат `admin2` с
   серийным номером из раздела 10.
6. Убедиться, что портал определил пользователя как `admin2`.

Логин и пароль вводиться не должны. Backend получает `admin2` из клиентского
сертификата, после чего выполняет поиск групп и атрибутов в OpenLDAP.

## 13. Проверка административного интерфейса и аудита

Снова войти как `admin1` и открыть «Управление клиентской аутентификацией» →
«Программные сертификаты».

У завершённой заявки `admin2` должны отображаться:

- состояние `COMPLETED`;
- выбранное имя рабочего места;
- платформа `WINDOWS`;
- защита `WINDOWS_TPM`;
- уровень `TPM_DECLARED`;
- серийный номер сертификата.

В журнале аудита должны присутствовать события:

- `SOFTWARE_CERTIFICATE_ENROLLMENT_CREATED`;
- `SOFTWARE_CERTIFICATE_ENROLLMENT_CLAIMED`;
- `SOFTWARE_CERTIFICATE_ENROLLMENT_ISSUED`;
- `SOFTWARE_CERTIFICATE_ENROLLMENT_COMPLETED`.

Не должно быть успешного события выпуска переносимого PFX.

## 14. Негативная проверка выбранного рабочего места

Этот тест выполняется только с новой заявкой, до её успешного запуска.

1. Создать новый одноразовый установщик для конкретного активного рабочего места.
2. Передать копию на другую машину, где нет сертификата выбранного места.
3. Запустить установщик.

Ожидается сообщение:

`Сертификат доверенного рабочего места с TPM-ключом не найден в хранилище текущего пользователя.`

Билет при этом не должен перейти в `COMPLETED`. После теста можно запустить тот
же файл на правильной машине, если его 15-минутный срок ещё не истёк.

## 15. Проверка отзыва и повторного выпуска на другой машине

1. Войти как `admin1`.
2. В таблице программных сертификатов найти активный сертификат `admin2`.
3. Записать его серийный номер.
4. Нажать «Отозвать».
5. Полностью закрыть браузер и повторить вход с отозванным сертификатом.

Отозванный сертификат не должен появляться в разрешённом списке локального
агента или должен быть отклонён backend до создания пользовательской сессии.

После отзыва:

1. выбрать другое активное доверенное рабочее место;
2. создать новый одноразовый установщик для `admin2`;
3. выполнить разделы 8–13 на новой машине;
4. убедиться, что серийный номер нового сертификата отличается от отозванного;
5. убедиться, что старый сертификат остаётся в состоянии `REVOKED`, а новый —
   `ACTIVE`.

Это подтверждает, что пользователь не закреплён за рабочим местом постоянно, но
каждый конкретный закрытый ключ остаётся в TPM той машины, где он был создан.

## 16. Дополнительная проверка Linux

Раздел применим только к уже активированному доверенному Linux-устройству. На
нём должны быть установлены OpenSSL 3, `tpm2-openssl`, `curl`, `python3` и
`base64`, а также должен существовать файл:

`${XDG_CONFIG_HOME:-$HOME/.config}/password-manager/trusted-workstation.json`

Ожидаемая структура файла:

```json
{"deviceId":"UUID устройства","certificatePath":"/абсолютный/путь/device-cert.pem","privateKeyPath":"/абсолютный/путь/device-key.tss"}
```

Проверить TPM2 provider:

```bash
openssl list -providers -provider tpm2 | grep tpm2
```

В интерфейсе выбрать `admin2` и активное Linux-устройство. Будет скачан файл
`certificate-installation-admin2.sh`.

Проверить SHA-256:

```bash
sha256sum "$HOME/Downloads/certificate-installation-admin2.sh"
```

Запустить установщик:

```bash
chmod 700 "$HOME/Downloads/certificate-installation-admin2.sh" && "$HOME/Downloads/certificate-installation-admin2.sh"
```

Проверить установленные файлы:

```bash
find "${XDG_DATA_HOME:-$HOME/.local/share}/password-manager/user-certificates/admin2" -maxdepth 1 -type f -printf '%f %m\n'
```

Ожидаются `certificate.pem`, `chain.pem`, `private-key.tss` и `metadata.json`.
Файл `private-key.tss` содержит TPM-объект, а не переносимый обычный PEM-ключ.

Проверить метаданные:

```bash
python3 -m json.tool "${XDG_DATA_HOME:-$HOME/.local/share}/password-manager/user-certificates/admin2/metadata.json"
```

Ожидаются `keyProvider: tpm2-openssl` и `keyProtection: TPM_DECLARED`. В таблице
заявок backend должны отображаться `LINUX_TPM2` и `TPM_DECLARED`.

## 17. Диагностика типовых ошибок

### «Для выпуска требуется готовый TPM 2.0»

Проверить `Get-Tpm`. Для виртуальной машины добавить виртуальный TPM 2.0 и
повторно подготовить его средствами гостевой Windows. Установщик намеренно не
переходит на software provider.

### «Сертификат доверенного рабочего места ... не найден»

Установщик запущен не на выбранной машине либо не в том Windows-профиле. Нужно
выбрать правильное устройство или зарегистрировать его в текущем профиле.

### «Для пользователя уже существует действующий программный сертификат»

Сначала окончательно отозвать старый сертификат. Приостановки недостаточно для
выпуска второго действующего сертификата.

### «Для пользователя уже зарегистрирован аппаратный токен»

Это штатное ограничение. Пользователь с действующим аппаратным токеном не может
одновременно получить программный сертификат.

### «Одноразовый файл уже использован» или «срок истёк»

Сформировать и скачать новую заявку. Не пытаться изменять секрет внутри файла.

### Ошибка TLS или недоверенный сертификат сервера

Проверить доступность `3443`, соответствие адреса SAN серверного сертификата и
то, что установщик получен из текущей заявки. Не отключать проверку TLS и не
добавлять `-SkipCertificateCheck`.

### Заявка остановилась на `CERTIFICATE_ISSUED`

Сервер уже подписал CSR, но не получил доказательство владения новым ключом.
Проверить журнал установщика и наличие сертификата в `Cert:\CurrentUser\My`.
Повторно использовать тот же билет нельзя; после истечения срока создать новую
заявку. Не считать такой сертификат активным, пока нет состояния `COMPLETED`.

## 18. Критерии успешного испытания

Функционал считается работоспособным, если одновременно выполнены условия:

- заявка завершилась состоянием `COMPLETED`;
- сертификат `admin2` имеет закрытый ключ;
- провайдер ключа — `Microsoft Platform Crypto Provider` либо `tpm2-openssl`;
- экспорт приватного ключа завершается отказом;
- повторный запуск билета отклоняется;
- `admin2` входит без логина и пароля;
- в интерфейсе записаны `WINDOWS_TPM`/`LINUX_TPM2` и `TPM_DECLARED`;
- аудит содержит все четыре события выпуска;
- после отзыва старый сертификат не позволяет войти;
- новый сертификат можно выпустить на другом доверенном месте.

## 19. Граница текущей гарантии

`TPM_DECLARED` означает, что официальный установщик выбрал TPM-провайдер,
проверил запрет экспорта и доказал серверу владение созданным ключом. Это уже
защищает штатно созданный ключ от обычного экспорта и использования на другом
физическом TPM.

Это ещё не `TPM_ATTESTED`: сервер не проверяет цепочку EK, ключ AK и TPM quote,
привязанный к CSR. Поэтому специально изменённый клиент теоретически может
отправить ложную декларацию о TPM. До реализации серверной EK/AK-attestation
нельзя считать испытание защитой от модифицированного клиента или клонирования
виртуального TPM на уровне гипервизора.
