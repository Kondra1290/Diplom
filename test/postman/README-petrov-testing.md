# Postman: petrov testing certificate

## Импорт

Импортируйте:

1. `Petrov_Testing.postman_collection.json`;
2. `Petrov_Testing.postman_environment.json`.

Выберите окружение `Diplom - petrov testing`.

## Клиентский сертификат

В **Settings -> Certificates -> Add Certificate** укажите:

- Host: `diplom.demo.test`;
- Port: `3000`;
- PFX file: `C:\Users\X\Diplom\backend\certs\testing\petrov-testing.pfx`;
- Passphrase: `12345678`.

Поля **CRT file** и **KEY file** оставьте пустыми. Для пары
`diplom.demo.test:3000` должна существовать только одна запись сертификата.
Удалите ранее добавленные записи `admin1` и `approver1` для этого host/port,
иначе Postman может выбрать не тот сертификат.

`petrov-testing-cert.pem` содержит только публичный сертификат и без закрытого
ключа не может выполнять клиентскую mTLS-аутентификацию. Для Postman следует
использовать PFX.

Коллекция содержит только GET-запросы и не создаёт заявки или PAM-сессии.
