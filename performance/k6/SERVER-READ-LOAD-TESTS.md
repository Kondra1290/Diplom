# Нагрузочные испытания серверной части

Сценарии из этого документа не выпускают сертификаты, не регистрируют
аппаратные токены и не добавляют доверенные рабочие места. Для запросов
используются уже подготовленные испытательные сертификаты.

## Установка обновлённых сценариев на Ubuntu

Из PowerShell в каталоге `C:\Users\X\Diplom`:

```powershell
scp .\performance\k6\server-read-load.js .\performance\k6\run-load-test.sh .\performance\k6\run-multi-user-read-test.sh kas@192.168.56.11:/opt/lightweight-pam-loadtest/
```

На Ubuntu:

```bash
chmod +x /opt/lightweight-pam-loadtest/run-load-test.sh /opt/lightweight-pam-loadtest/run-multi-user-read-test.sh
```

## 1. Доступность серверного процесса и PostgreSQL

```bash
VUS=10 STAGE_UP=10s STAGE_HOLD=1m STAGE_DOWN=10s REPORT_NAME=health-10vu /opt/lightweight-pam-loadtest/run-load-test.sh health
```

Команда создаёт нагрузку на маршруты проверки жизнеспособности и готовности.
Ожидается отсутствие неуспешных HTTP-запросов и выполнение порогов времени
ответа. Результаты: `health-10vu.html`, `health-10vu-summary.json` и
`health-10vu-vmstat.txt` в `/opt/lightweight-pam-loadtest/reports`.

Действия оператора: запустить команду, дождаться итоговой таблицы k6, сохранить
строки `checks`, `http_req_failed` и `http_req_duration`.

## 2. Определение личности по десяти сертификатам

```bash
READ_PROFILE=identity USER_COUNT=10 ITERATIONS_PER_USER=100 START_INTERVAL_SECONDS=1 /opt/lightweight-pam-loadtest/run-multi-user-read-test.sh
```

Каждый `testuser1`–`testuser10` сто раз обращается к `GET /ldap/me` со своим
сертификатом. Проверяются клиентский TLS, проверка сертификата, сопоставление
личности и чтение OpenLDAP. Ожидаются 1000 успешных итераций и нулевой
`http_failure_rate`.

Общая таблица создаётся как
`server-read-identity-ДАТА-ВРЕМЯ-iter100-users.csv`; рядом находятся HTML,
JSON и журнал каждого пользователя, а также общий файл `vmstat`.

Действия оператора: запустить команду и проверить в общей таблице все десять
строк пользователей. При ошибке открыть `.log` и `-summary.json` конкретного
пользователя.

## 3. Чтение каталога ресурсов

```bash
READ_PROFILE=catalog USER_COUNT=10 ITERATIONS_PER_USER=100 START_INTERVAL_SECONDS=1 /opt/lightweight-pam-loadtest/run-multi-user-read-test.sh
```

Каждый пользователь сто раз выполняет `GET /resources`. Проверяются
сертификатная личность, OpenLDAP, применение правил доступа и формирование
доступного пользователю каталога. Ожидаются 1000 успешных итераций.

Общая таблица создаётся как
`server-read-catalog-ДАТА-ВРЕМЯ-iter100-users.csv`; остальные результаты
располагаются рядом.

Действия оператора: после завершения сравнить `p95_read_ms` между
пользователями и убедиться, что `read_success_rate` равен 1.

## 4. Чтение журнала аудита

```bash
READ_PROFILE=audit VUS=5 DURATION=1m AUDIT_LIMIT=200 REPORT_NAME=audit-5vu-1m /opt/lightweight-pam-loadtest/run-load-test.sh server-read
```

Пять виртуальных пользователей с административным сертификатом читают по 200
последних записей через `GET /audit`. Проверяется чтение и преобразование
журнала PostgreSQL. Данные не изменяются.

Ожидаются файлы `audit-5vu-1m.html`, `audit-5vu-1m-summary.json` и
`audit-5vu-1m-vmstat.txt`.

Действия оператора: дождаться завершения и проверить процентили
`pam_server_read_duration`, долю `pam_server_read_success` и загрузку
генератора в `vmstat`.

## 5. Административные списки

```bash
READ_PROFILE=admin-lists VUS=2 DURATION=1m REPORT_NAME=admin-lists-2vu-1m /opt/lightweight-pam-loadtest/run-load-test.sh server-read
```

Одна итерация читает пользователей, ресурсы, привязки сертификатов, заявки на
программные сертификаты и токены, список токенов, доверенные устройства,
заявки на их регистрацию, согласования доступа и изменения политики.

Ожидаются файлы `admin-lists-2vu-1m.html`,
`admin-lists-2vu-1m-summary.json` и `admin-lists-2vu-1m-vmstat.txt`.

Действия оператора: в HTML открыть разбивку по метке `endpoint`. Если общий
порог нарушен, определить конкретный медленный список по этой метке.

## 6. Очереди консоли согласующего

```bash
READ_PROFILE=approver-lists VUS=2 DURATION=1m REPORT_NAME=approver-lists-2vu-1m /opt/lightweight-pam-loadtest/run-load-test.sh server-read
```

Читаются очереди согласований доступа, изменений политики, программных
сертификатов, токенов и действий с ними, а также доверенных устройств и заявок
на регистрацию или удаление. Решения по заявкам не принимаются.

Ожидаются файлы `approver-lists-2vu-1m.html`,
`approver-lists-2vu-1m-summary.json` и
`approver-lists-2vu-1m-vmstat.txt`.

Действия оператора: проверить отсутствие 403 и 5xx, затем сравнить задержки
отдельных очередей по метке `endpoint`.

## 7. Диагностика

Чтение последнего сохранённого состояния:

```bash
REFRESH_DIAGNOSTICS=false VUS=5 ITERATIONS=100 REPORT_NAME=diagnostics-read-5vu-100iter /opt/lightweight-pam-loadtest/run-load-test.sh diagnostics
```

Принудительная проверка компонентов и ресурсов:

```bash
REFRESH_DIAGNOSTICS=true VUS=2 ITERATIONS=10 REPORT_NAME=diagnostics-refresh-2vu-10iter /opt/lightweight-pam-loadtest/run-load-test.sh diagnostics
```

Первая команда нагружает чтение диагностической сводки. Вторая запускает
более дорогие активные проверки зависимостей; её нагрузку следует увеличивать
только после анализа десяти итераций. Результаты имеют заданные в командах
имена с расширениями `.html`, `-summary.json` и `-vmstat.txt`.

Действия оператора: сначала выполнить чтение, затем обновление. В отчёте
проверить `pam_diagnostics_success`, задержки компонентов и ресурсов, а также
отсутствие HTTP 500.

## 8. Согласование и однократное использование разрешения

```bash
RESOURCE_CODE=grafana /opt/lightweight-pam-loadtest/run-approval-workflow.sh
```

Команда проверяет создание заявки пользователем, решение отдельного
согласующего, однократное использование разрешения, открытие соединителя и
закрытие сеанса. Для каждого из трёх этапов создаётся отдельная JSON-сводка.

Действия оператора: запускать этот профиль после успешных испытаний чтения и
проверить, что этапы `request`, `decision` и `consume` завершились с успешностью
100 %. Прямой многопользовательский профиль для `grafana` не применяется,
поскольку текущая политика ресурса требует согласования.

## Просмотр результатов

Последние созданные файлы:

```bash
ls -lt /opt/lightweight-pam-loadtest/reports | head -30
```

Общая таблица многопользовательского испытания:

```bash
column -s, -t < /opt/lightweight-pam-loadtest/reports/ИМЯ-ФАЙЛА-users.csv
```

Краткие показатели JSON:

```bash
jq '{iterations:.metrics.iterations,requests:.metrics.http_reqs,failed:.metrics.http_req_failed,read_success:.metrics.pam_server_read_success,p95_read_ms:.metrics.pam_server_read_duration["p(95)"]}' /opt/lightweight-pam-loadtest/reports/ИМЯ-ФАЙЛА-summary.json
```

Копирование отчётов на хост из PowerShell:

```powershell
scp "kas@192.168.56.11:/opt/lightweight-pam-loadtest/reports/*" .\reports\
```

HTML открывается в браузере с хостового компьютера. Метрики также поступают в
Prometheus и Grafana, если Prometheus отвечает на `127.0.0.1:9090`; серии
разделяются метками `test_profile`, `test_run` и `test_user`.
