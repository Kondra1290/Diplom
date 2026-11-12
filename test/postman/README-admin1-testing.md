# Postman: admin1 testing certificate

## Импорт

Импортируйте два файла:

1. `Admin1_Testing.postman_collection.json`;
2. `Admin1_Testing.postman_environment.json`.

Выберите окружение `Diplom - admin1 testing`.

## Клиентский сертификат

В Postman откройте **Settings -> Certificates -> Add Certificate** и укажите:

- Host: `diplom.demo.test`;
- Port: `3000`;
- PFX file: `C:\Users\X\Diplom\backend\certs\testing\admin1-testing.pfx`;
- Passphrase: `12345678`.

Поля **CRT file** и **KEY file** оставьте пустыми. Для пары
`diplom.demo.test:3000` должна существовать только одна запись сертификата.
Перед тестированием другого пользователя удалите текущую запись и добавьте его
PFX.

PEM-файлы для ручного запуска не требуются. Коллекция содержит только
безопасные GET-запросы и не изменяет состояние системы.

## Ожидаемый результат

- 10 запросов выполнено;
- 15 проверок пройдено;
- `admin1` распознан как системный администратор;
- testing-сертификат отсутствует в административном реестре;
- API согласующего возвращает ожидаемый `403 Forbidden`.
