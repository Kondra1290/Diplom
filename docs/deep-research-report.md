# Резюме архитектуры учебного проекта менеджера паролей

Проект следует реализовывать как **учебный модульный монолит**: React/Vite на клиенте, NestJS/Node.js на сервере, OpenLDAP как источник пользователей и групп, OPA как внешний policy engine, Vault как единственное хранилище секретов, PostgreSQL как отдельное хранилище аудита. Базовая логика и границы ответственности прямо описаны в главе 2 PDF: фронтенд не ходит напрямую в LDAP/Vault/БД, а бэкенд выступает центральной точкой оркестрации и аудита (стр. 10–20) fileciteturn0file0

## Стек технологий

### Рекомендуемый стек и альтернативы

| Компонент | Рекомендуемая версия | Альтернатива | Назначение |
|---|---:|---|---|
| Frontend | **React 19 + TypeScript** | React 18 | UI: вход, запрос доступа, просмотр результата, журнал аудита |
| Сборка frontend | **Vite 7.x / latest stable** | Vite 6.x | Быстрый dev-сервер и сборка `react-ts` шаблона |
| Backend | **NestJS latest stable** | Express/Fastify без Nest | REST API и модульная серверная логика |
| Runtime | **Node.js 24 LTS** | Node.js 22 LTS | Базовая среда выполнения для Nest/Vite |
| Audit DB | **PostgreSQL 17/18** | PostgreSQL 16 | Хранение `audit_logs` и справочников |
| LDAP | **OpenLDAP 2.6 LTS** | FreeIPA/AD для будущего | Источник пользователей, групп и атрибутов |
| Policy Engine | **OPA latest stable** | Casbin | Внешняя проверка политик доступа через REST API |
| Secrets | **Vault latest stable** | нет для MVP | Единственное место хранения секретов |
| Vault engine | **KV v2** | KV v1 | Хранение паролей/токенов/ключей по путям ресурсов |
| IDE | **VS Code** | JetBrains WebStorm + IntelliJ | Разработка frontend/backend, работа с Git |
| VCS | **Git** | нет | Контроль версий |
| DB GUI | **DBeaver / pgAdmin** | psql | Просмотр аудита и выполнение SQL |
| LDAP GUI | **Apache Directory Studio** | ldapsearch + LDIF | Просмотр дерева LDAP и правка LDIF |
| ОС хоста | **Windows 11** | Windows 10 / Ubuntu Desktop | Удобная локальная разработка |
| ОС VM | **Ubuntu Server 24.04 LTS** | Ubuntu 22.04 LTS | OpenLDAP и целевой ресурс |

Выбор React, TypeScript, Vite, NestJS, Node.js, OpenLDAP, OPA, Vault KV и PostgreSQL совпадает с технологическим стеком в PDF (стр. 25–26). Для команд и требований среды опора — официальные документы Vite, NestJS, Node, Vault, OPA, PostgreSQL и OpenLDAP. fileciteturn0file0 citeturn5search0turn5search6turn1search5turn1search7turn4search1turn0search1turn3search3turn6search1

### Минимальные ресурсы VM

| Вариант | CPU | RAM | Disk | Назначение |
|---|---:|---:|---:|---|
| Windows хост + Ubuntu VM | Host: 4 vCPU | Host: 16 GB | 80+ GB | Разработка на хосте; LDAP + target на VM |
| Ubuntu VM для LDAP + target | 2 vCPU | 2–4 GB | 20–30 GB | `slapd`, nginx/ssh |
| Вариант «всё на одной Ubuntu VM» | 4 vCPU | 8 GB | 40–60 GB | frontend, backend, PostgreSQL, OPA, Vault, OpenLDAP, target |

Это не нормативные требования, а практический минимум для демонстрационного стенда без контейнеров.

### Инструменты разработки

- **Node.js 24 LTS**: покрывает требование NestJS `>=20` и текущие требования Vite к Node.js. citeturn5search6turn5search0turn1search5
- **VS Code**: рекомендован как лёгкая IDE; Windows user setup — стандартный вариант установки. citeturn9search1turn9search2
- **Git**: установить стандартный Git for Windows. citeturn7search3
- **Apache Directory Studio**: удобный LDAP browser/LDIF editor для OpenLDAP. citeturn7search0turn7search1
- **DBeaver Community**: удобно для PostgreSQL и просмотра `audit_logs`. citeturn8search1

## Архитектурные паттерны и слои

### Слои системы

1. **Клиентский уровень** — React UI: вход, выбор ресурса, запрос доступа, просмотр результата, просмотр журнала для администратора (стр. 10, 18). fileciteturn0file0  
2. **Серверный уровень** — NestJS API: центральная точка обработки всех запросов (стр. 10, 16; BR-7). fileciteturn0file0  
3. **Функциональные модули** — аутентификация, заявки, принятие решений, управление секретами, аудит (стр. 14–15). fileciteturn0file0  
4. **Внешние системы** — OpenLDAP, OPA, Vault, целевой ресурс (стр. 11–15). fileciteturn0file0  
5. **Хранилище аудита** — отдельная БД аудита с `audit_logs` и справочниками (стр. 20–24). fileciteturn0file0

### Паттерны и принципы

- **Компонентная архитектура UML**: базовые элементы — компоненты, интерфейсы и зависимости; для обзорной диаграммы допустимо показывать только зависимости без портов и интерфейсов, а для детальной — required/provided interfaces. Это хорошо подходит для твоей схемы frontend/backend/modules/external systems (PDF по компонентным диаграммам, стр. 1–6). fileciteturn0file1
- **Backend-for-Frontend / central orchestrator**: фронтенд не обращается напрямую к LDAP, Vault, БД и журналу; всё проходит через backend API (стр. 16; BR-4, BR-5, BR-6, BR-7). fileciteturn0file0
- **Policy-as-code**: OPA получает только контекст запроса и возвращает решение `allow/deny`; OPA не забирает секреты и не выполняет бизнес-операции (стр. 16, 19; BR-10, FR-14). fileciteturn0file0
- **Secrets isolation**: все секреты хранятся только в Vault; приложение и БД хранят только служебные данные и пути к секретам (стр. 16, 19; BR-13, BR-14, FR-18, FR-19). fileciteturn0file0
- **Audit trail + normalized reference data**: `audit_logs` хранит события, а справочники — типы событий, источники, результаты, severity, actions, object types (стр. 20–24). fileciteturn0file0
- **Least privilege**: доступ проверяется перед любой выдачей секрета; администраторам не даётся тотальный доступ автоматически (стр. 16–17; BR-8, BR-17, BR-29). fileciteturn0file0

### Границы ответственности

- **Frontend**: только отправка запросов и отображение результата.
- **Backend API**: orchestration, mapping ролей, вызовы LDAP/OPA/Vault, запись аудита.
- **Authentication module**: проверка доверенного клиентского сертификата,
  получение идентификатора из его `CN` и поиск пользователя по `uid` в LDAP.
- **Decision module**: формирование input для OPA.
- **Secrets module**: чтение/обновление секрета в Vault.
- **Audit module**: единый формат и запись событий.
- **Target resource**: внешний объект; после выдачи секрета пользователь подключается к нему напрямую (стр. 13, 20; FR-38, FR-39). fileciteturn0file0

## Текущие договорённости и логика работы

### Пошаговый сценарий запроса доступа

1. Браузер устанавливает mTLS-соединение и предъявляет клиентский сертификат;
   пользователь не вводит логин и пароль.  
2. Backend проверяет сертификат, получает идентификатор из `CN`, находит
   пользователя в OpenLDAP по `uid` и получает группы/атрибуты.  
3. Backend сопоставляет LDAP-группы с ролью системы.  
4. Пользователь выбирает ресурс и действие.  
5. Backend создаёт `correlation_id` и событие заявки.  
6. Backend отправляет в OPA `input = { user, groups, role, resource, action }`.  
7. Если `deny`: backend **не** обращается к Vault, пишет audit-события решения и отказа, возвращает безопасное сообщение без внутренних деталей (стр. 16–17, 19–20; BR-11, BR-24, FR-16). fileciteturn0file0  
8. Если `allow`: backend пишет audit-событие решения, читает секрет из Vault, пишет факт обращения к Vault и выдачи секрета, возвращает секрет/инструкцию подключения (стр. 11–13, 19–20; FR-17, FR-24, FR-29, FR-30). fileciteturn0file0  
9. Если target не интегрирован с аудитом, система фиксирует только факт выдачи секрета, а не факт реального входа на ресурс (стр. 17; BR-26). fileciteturn0file0

### Структура БД

**Минимум для MVP**:
- `audit_logs`
- `audit_event_types`
- `audit_sources`
- `audit_results`
- `audit_severity_levels`
- `audit_object_types`
- `audit_actions`

**Рекомендуемые прикладные таблицы**:
- `resources` — описание ресурса и путь к секрету в Vault  
- `access_requests` — заявка на доступ, статус, время, пользователь  

Требование к ресурсам, заявкам и отдельной БД аудита следует из FR-10, FR-11, FR-19, FR-33, FR-37 (стр. 18–20). fileciteturn0file0

### Формат audit-события

На уровне backend/audit-модуля лучше использовать **коды**, а в БД раскладывать их по FK:

```json
{
  "correlation_id": "uuid",
  "event_type_code": "OPA_ALLOW",
  "source_code": "BACKEND",
  "result_code": "ALLOW",
  "severity_code": "INFO",
  "action_code": "check_access",
  "object_type_code": "secret_resource",
  "actor_username": "ivanov",
  "actor_role": "user",
  "actor_groups": "employees,linux-admins",
  "object_name": "prod-linux-01",
  "ip_address": "10.10.1.15"
}
```

**Обязательные поля аудита по PDF**: `created_at`, тип события, источник, результат, severity, действие, тип объекта, `actor_username`, `actor_role`, `actor_groups`, `object_name`, `ip_address` (стр. 24). Практически стоит **добавить** `correlation_id`, потому что он обязателен по BR-22/FR-32, хотя на ER-диаграмме не показан как колонка (стр. 17, 20, 24). fileciteturn0file0

### Требования к логированию и безопасности

- Логировать успешный и неуспешный вход, создание заявки, результат политики, обращение к Vault, выдачу секрета, отказ, административные действия (стр. 17, 19–24). fileciteturn0file0
- **Никогда не логировать** пароль, токен, ключ, secret value, Vault token (стр. 11, 17, 20–21; BR-21, FR-31). fileciteturn0file0
- Административные действия выделять отдельно от пользовательских (стр. 17; BR-27). fileciteturn0file0
- Сообщения об отказе не должны раскрывать пути Vault, детали LDAP и внутреннюю логику политики (стр. 17; BR-24). fileciteturn0file0

### Развёртывание без контейнеров

**Предпочтительный учебный вариант**:
- **Windows host**: frontend, backend, PostgreSQL, OPA, Vault, VS Code, Git.
- **Ubuntu VM**: OpenLDAP + целевой ресурс (nginx/ssh).

**Упрощённый вариант**:
- одна **Ubuntu VM** со всем стеком для демонстрации.

Это соответствует договорённостям из переписки: без контейнеров, без Postman, запуск через браузер, `curl` и PowerShell.

## Команды и шаблоны инициализации

### Структура проекта

| Папка | Назначение |
|---|---|
| `frontend/` | React + TS + Vite UI |
| `backend/` | NestJS API и модули |
| `policy/` | Rego-политики OPA |
| `database/` | SQL-схемы и seed-данные |
| `ldap/` | LDIF-файлы пользователей и групп |
| `vault/` | скрипты инициализации секрета |
| `infra/` | конфиги запуска OPA/Vault/nginx/systemd |
| `README.md` | запуск, переменные окружения, сценарии |

### Инициализация

```bash
# backend
npm i -g @nestjs/cli
nest new backend

# frontend
npm create vite@latest frontend -- --template react-ts

# dev run
cd backend && npm run start:dev
cd frontend && npm install && npm run dev
```

Nest CLI и `start:dev` документированы в NestJS; шаблон `react-ts` и `npm create vite@latest` — в Vite. citeturn5search6turn5search0

### OPA и Vault

```bash
# OPA
opa run --server ./policy/access.rego

# Vault dev mode
vault server -dev -dev-root-token-id="dev-only-token"

# пример KV v2
vault secrets enable -path=secret -version=2 kv
vault kv put secret/resources/prod-linux-01 username=admin password='P@ssw0rd!'
```

OPA запускается как HTTP server на `localhost:8181`, а решения можно запрашивать через `POST /v1/data/...` с `{"input": ...}`; Vault `-dev` предназначен только для разработки и теряет данные при рестарте. citeturn4search1turn4search0turn0search8turn0search1turn3search3

### Минимальная SQL-схема аудита

```sql
create table audit_event_types (
  id serial primary key,
  code varchar(64) unique not null,
  name varchar(128) not null
);

create table audit_sources (
  id serial primary key,
  code varchar(64) unique not null,
  name varchar(128) not null
);

create table audit_results (
  id serial primary key,
  code varchar(64) unique not null,
  name varchar(128) not null
);

create table audit_severity_levels (
  id serial primary key,
  code varchar(32) unique not null,
  name varchar(128) not null
);

create table audit_object_types (
  id serial primary key,
  code varchar(64) unique not null,
  name varchar(128) not null
);

create table audit_actions (
  id serial primary key,
  code varchar(64) unique not null,
  name varchar(128) not null
);

create table audit_logs (
  id bigserial primary key,
  created_at timestamp not null default now(),
  correlation_id uuid not null,
  event_type_id int not null references audit_event_types(id),
  source_id int not null references audit_sources(id),
  result_id int not null references audit_results(id),
  severity_id int not null references audit_severity_levels(id),
  action_id int not null references audit_actions(id),
  object_type_id int not null references audit_object_types(id),
  actor_username varchar(128) not null,
  actor_role varchar(64),
  actor_groups text,
  object_name varchar(255),
  ip_address varchar(64)
);
```

Состав справочников и полей `audit_logs` опирается на ER-диаграмму и таблицы 3–10 PDF; `correlation_id` добавлен как практическое расширение по BR-22/FR-32 (стр. 17, 20–24). fileciteturn0file0

## Источники

- **Основной PDF проекта**: глава 2 «Архитектура менеджера паролей», бизнес-правила, функциональные требования, ER-диаграмма и стек технологий (стр. 10–25). fileciteturn0file0
- **PDF по UML компонентам**: компоненты, интерфейсы, зависимости, overview-представление, порты и соединители (стр. 1–6). fileciteturn0file1
- **Официальные сайты технологий**: NestJS CLI и dev run citeturn5search6turn0search4; Vite `react-ts` scaffold и Node requirements citeturn5search0; Node.js LTS citeturn1search5; OPA server mode и Data API citeturn4search1turn4search0; Vault dev mode и KV engine citeturn0search1turn0search8turn3search3; PostgreSQL current docs and Windows installer citeturn1search7turn1search0; OpenLDAP 2.6 quick start and LTS release citeturn6search1turn2search0; Apache Directory Studio citeturn7search0turn7search1; DBeaver Community citeturn8search1; Git for Windows citeturn7search3; VS Code Windows setup citeturn9search1
