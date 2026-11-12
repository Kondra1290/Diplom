# Postman: approver1 testing certificate

## Импорт

Импортируйте:

1. `Approver1_Testing.postman_collection.json`;
2. `Approver1_Testing.postman_environment.json`.

Выберите окружение `Diplom - approver1 testing`.

## Клиентский сертификат

В **Settings -> Certificates -> Add Certificate** укажите:

- Host: `diplom.demo.test`;
- Port: `3000`;
- PFX file: `C:\Users\X\Diplom\backend\certs\testing\approver1-testing.pfx`;
- Passphrase: `12345678`.

Поля **CRT file** и **KEY file** оставьте пустыми. Для пары
`diplom.demo.test:3000` должна существовать только одна запись сертификата.
Перед тестированием другого пользователя удалите текущую запись и добавьте его
PFX.

Файл `approver1-testing-cert.pem` содержит только публичный сертификат. Без
соответствующего закрытого ключа он не может использоваться для клиентского
mTLS. Поэтому для самостоятельного запуска рекомендуется PFX.

Коллекция содержит только GET-запросы и не принимает решений по реальным
заявкам.
