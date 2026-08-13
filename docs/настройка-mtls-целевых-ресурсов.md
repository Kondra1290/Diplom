# Исходящее HTTPS/mTLS к целевым ресурсам

## Назначение

Backend больше не обращается к целевым ресурсам по HTTP. Все HTTP-коннекторы используют единый транспорт, который:

- принимает только URL со схемой `https://`;
- проверяет `host:port` по `ACCESS_TARGET_ALLOWLIST`;
- проверяет сертификат целевого шлюза по выделенному CA;
- предъявляет клиентский сертификат `password-manager-backend`;
- требует TLS 1.2 или TLS 1.3;
- запрещает автоматические перенаправления и использование системного HTTP proxy.

Один CA bundle может содержать несколько доверенных CA, поэтому механизм применяется не только к Grafana. Каждый новый HTTP-ресурс должен иметь HTTPS/mTLS endpoint и быть явно добавлен в allowlist. Для production рекомендуется использовать организационную PKI и отдельные сертификатные профили для разных сетевых зон.

## Изменение жизненного цикла пароля

Пароль больше не хранится в `ActiveAccessSession`.

При создании доступа backend выполняет следующую последовательность:

1. После разрешения OPA читает учётные данные из Vault.
2. Немедленно копирует их в очищаемые буферы и удаляет поля из объекта ответа Vault.
3. Выполняет вход в целевой ресурс через HTTPS/mTLS.
4. Для демонстрационного ресурса обменивает логин и пароль на opaque session cookie и сохраняет только cookie.
5. Для Grafana также сохраняет только opaque session cookie.
6. В блоке `finally` обнуляет временные буферы и удаляет ссылки на строки.
7. При закрытии или истечении demo-сессии выполняет upstream logout и обнуляет cookie; Grafana-cookie также обнуляется локально.

Среда JavaScript не гарантирует физическое обнуление всех копий неизменяемых строк, созданных JSON-парсером или TLS/HTTP-библиотекой. Реализация минимизирует время и количество копий, но абсолютное исключение пароля из памяти возможно только при беспарольной аутентификации.

## Подготовленные сертификаты учебного стенда

Скрипт `resource-gateway/generate-certificates.ps1` создаёт отдельный CA, серверный сертификат Ubuntu-шлюза и клиентский сертификат backend. Уже созданные материалы находятся в:

- `resource-gateway/pki/server-cert.pem`;
- `resource-gateway/pki/server-key.pem`;
- `resource-gateway/pki/ca-cert.pem`;
- `backend/certs/resource-gateway-client-cert.pem`;
- `backend/certs/resource-gateway-client-key.pem`;
- `backend/certs/resource-target-ca-cert.pem`.

CA private key учебного стенда находится в общей папке только для разработки. В production CA private key должен находиться вне серверов приложения, в защищённой PKI/HSM либо в офлайн-хранилище.

## Настройка Ubuntu

Сначала остановить ранее запущенный демонстрационный Python-процесс на порту 8080 и запустить его только на loopback. Команда запуска должна быть одной строкой:

```bash
mkdir -p "$HOME/.local/state/password-manager-demo" && chmod 700 "$HOME/.local/state/password-manager-demo" && cd /media/sf_Diplom && python3 ./demo-resource/server.py --host 127.0.0.1 --port 8080 --test-user demo-test --admin-user demo-admin --credential-state-file "$HOME/.local/state/password-manager-demo/credentials.json"
```

Установить конфигурацию mTLS-шлюза:

```bash
sudo bash /media/sf_Diplom/resource-gateway/install-ubuntu.sh
```

Добавить подготовленный override Grafana и перезапустить её:

```bash
sudo mkdir -p /etc/systemd/system/grafana-server.service.d && sudo cp /media/sf_Diplom/grafana/grafana-server-password-manager.conf /etc/systemd/system/grafana-server.service.d/password-manager.conf && sudo systemctl daemon-reload && sudo systemctl restart grafana-server
```

Проверить, что внешне доступен только шлюз 8443, а Grafana и demo resource слушают loopback:

```bash
sudo ss -lntp | grep -E ':8443|:3000|:8080'
```

Ожидается:

- Nginx слушает `0.0.0.0:8443`;
- Grafana слушает `127.0.0.1:3000`;
- Python demo resource слушает `127.0.0.1:8080`.

При первом запуске демонстрационный ресурс запрашивает действующие пароли из
Vault и сохраняет только их соли и PBKDF2-хэши. После успешной PAM-ротации файл
обновляется атомарно, поэтому новый пароль продолжает работать после перезапуска
Ubuntu. Значения паролей в файл не записываются.

После обновления исходного кода повторно установите конфигурацию Nginx и
перезапустите демонстрационный процесс. Команды должны выполняться в Ubuntu:

```bash
sudo bash /media/sf_Diplom/resource-gateway/install-ubuntu.sh
```

Nginx не включается в автозапуск подготовленным скриптом. После включения Ubuntu его можно запустить вручную:

```bash
sudo systemctl start nginx
```

## Завершение настройки Windows

После настройки Ubuntu применить новую SQL-миграцию, которая переводит три текущих ресурса на `https://192.168.56.11:8443`:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\database\apply-schema.ps1
```

Проверить mTLS-шлюз без запуска backend:

```powershell
Set-Location C:\Users\X\Diplom; node.exe .\operations\check-target-mtls.mjs https://192.168.56.11:8443/health/demo; node.exe .\operations\check-target-mtls.mjs https://192.168.56.11:8443/health/grafana
```

После успешной проверки запустить проект:

```powershell
Set-Location C:\Users\X\Diplom; powershell.exe -ExecutionPolicy Bypass -File .\project.ps1 Start
```

## Ожидаемые безопасные отказы

- HTTP target URL отклоняется до сетевого запроса.
- HTTPS endpoint вне allowlist отклоняется до сетевого запроса.
- Соединение без клиентского сертификата backend отклоняется Nginx во время TLS handshake.
- Сертификат шлюза с неверным CA, SAN или истёкшим сроком отклоняется backend.
- Неверный пароль приводит к `TARGET_AUTH_FAILED`, сессия не создаётся.
- После успешного входа `ActiveAccessSession` не содержит поля `credentials` или пароля.
