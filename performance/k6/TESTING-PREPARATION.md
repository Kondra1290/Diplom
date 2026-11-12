# Подготовка расширенного тестирования k6

## Что подготовлено

В комплект входят следующие испытания:

1. `mtls-health.js` — доступность процесса и PostgreSQL.
2. `authenticated-read.js` — сертификат, OpenLDAP, аудит, каталог и OPA.
3. `access-session.js` — OPA, Vault, целевой коннектор и жизненный цикл сеанса.
4. `run-multi-user-access-test.sh` — параллельное открытие независимых сессий
   пользователями `testuser1`–`testuser10`.
5. `approval-request.js`, `approval-decide.js`, `approval-consume.js` — три
   ролевых этапа согласования доступа.
6. `diagnostics.js` — состояние внутренних компонентов и ресурсов.
7. `resilience-observer.js` — наблюдение за отказом и восстановлением.

Все изменяющие состояние испытания по умолчанию выполняются один раз. Выпуск
сертификатов, регистрация аппаратного токена и доверенного рабочего места не
включены в нагрузочный профиль: для них требуются одноразовые заявки,
физическое рабочее место и подтверждение защищённого хранения закрытого ключа.

## Проверки перед запуском

После каждого перевыпуска Testing CA старые PEM-файлы становятся
недействительными. Сначала скопировать на Ubuntu актуальные
`backend/certs/testing/*-testing.pfx`, затем обязательно выполнить:

```bash
PFX_PASSWORD=12345678 /opt/lightweight-pam-loadtest/prepare-testuser-certificates.sh
```

На Ubuntu должны существовать файлы:

- `/opt/lightweight-pam-loadtest/certs/petrov-cert.pem`;
- `/opt/lightweight-pam-loadtest/certs/petrov-key.pem`;
- `/opt/lightweight-pam-loadtest/certs/approver1-cert.pem`;
- `/opt/lightweight-pam-loadtest/certs/approver1-key.pem`;
- `/opt/lightweight-pam-loadtest/certs/admin1-cert.pem`;
- `/opt/lightweight-pam-loadtest/certs/admin1-key.pem`.

Для многопользовательского профиля дополнительно необходимы пары
`testuser1-cert.pem`/`testuser1-key.pem` —
`testuser10-cert.pem`/`testuser10-key.pem`. Они формируются из тестовых PFX:

```bash
PFX_PASSWORD=12345678 /opt/lightweight-pam-loadtest/prepare-testuser-certificates.sh
```

Проверка разрешения имени и доступности сервера:

```bash
getent hosts diplom.demo.test && curl --cert /opt/lightweight-pam-loadtest/certs/petrov-cert.pem --key /opt/lightweight-pam-loadtest/certs/petrov-key.pem --tls-max 1.2 -sS https://diplom.demo.test:3000/ldap/me
```

Проверка ролей:

```bash
curl --cert /opt/lightweight-pam-loadtest/certs/admin1-cert.pem --key /opt/lightweight-pam-loadtest/certs/admin1-key.pem --tls-max 1.2 -sS https://diplom.demo.test:3000/ldap/me && curl --cert /opt/lightweight-pam-loadtest/certs/approver1-cert.pem --key /opt/lightweight-pam-loadtest/certs/approver1-key.pem --tls-max 1.2 -sS https://diplom.demo.test:3000/ldap/me
```

## Последовательность пробных запусков

Выполнять команды следует по порядку. Переход к следующему шагу производится
только после успешного завершения предыдущего.

```bash
/opt/lightweight-pam-loadtest/run-load-test.sh smoke
```

```bash
/opt/lightweight-pam-loadtest/run-load-test.sh authenticated
```

```bash
/opt/lightweight-pam-loadtest/run-load-test.sh diagnostics
```

В текущей конфигурации `grafana` требует согласования. Прямой профиль
`access-session` намеренно отклоняет такой ресурс, поэтому выполняется полный
трёхэтапный сценарий:

```bash
RESOURCE_CODE=grafana /opt/lightweight-pam-loadtest/run-approval-workflow.sh
```

`run-multi-user-access-test.sh` используется только после появления ресурса с
`approvalRequired=false`. Код такого ресурса передаётся через `RESOURCE_CODE`;
использовать `grafana` с этой обёрткой нельзя.

## Данные, которые предоставляет оператор

Перед расширенными испытаниями необходимо подтвердить:

1. Код разрешённого ресурса без согласования для `petrov`.
2. Код разрешённого ресурса с обязательным согласованием для `petrov`.
3. Допустимо ли выполнять реальные соединения коннектора с этими ресурсами.
4. Допустимое число одновременных пользователей и длительность испытания.
5. Разрешено ли временно изменять предел 20 запросов доступа в минуту на
   сертификат в испытательной конфигурации.
6. Какая зависимость будет отключаться при испытании отказоустойчивости и в
   какое время это разрешено сделать.
7. Созданы ли отдельные временные пользователи для испытания выдачи и отзыва
   сертификатов и токенов.

## Ограничения интерпретации

- Один сертификат k6 представляет одну криптографическую личность, даже если
  одновременно запущено несколько виртуальных пользователей.
- Ubuntu одновременно является генератором нагрузки и размещает часть
  инфраструктуры, поэтому её предел может стать пределом испытания.
- Успешная загрузка регистрационного сценария не доказывает защищённость ключа;
  это подтверждается непосредственно на TPM или аппаратном токене.
- Испытание отказа выполняется только в демонстрационной среде. Остановка
  зависимости не производится автоматически текущими сценариями.
