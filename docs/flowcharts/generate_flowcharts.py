from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def normalize_terminators(body: str) -> str:
    """Leave exactly one GOST start/stop symbol in every diagram."""
    pattern = re.compile(
        r'^  (stop_[A-Za-z0-9_]+) '
        r'\[shape=box, style="rounded", label="Конец\\n([^"]+)"\];$',
        re.MULTILINE,
    )
    outcomes = pattern.findall(body)
    if len(outcomes) < 2:
        return body

    body = pattern.sub(
        lambda match: (
            f'  {match.group(1)} '
            f'[shape=box, label="{match.group(2)}"];'
        ),
        body,
    )
    joins = "\n".join(f"  {node_id} -> stop;" for node_id, _ in outcomes)
    return (
        body.rstrip()
        + '\n  stop [shape=box, style="rounded", label="Конец"];\n'
        + joins
        + "\n"
    )


def route_decision_edges(body: str) -> str:
    """Route decisions through the lower and right vertices per GOST 19.701-90."""
    diamonds = set(
        re.findall(r'^  ([A-Za-z0-9_]+) \[shape=diamond,', body, re.MULTILINE)
    )
    edge_pattern = re.compile(
        r'^(\s*)([A-Za-z0-9_]+) -> ([A-Za-z0-9_]+) '
        r'\[label="([^"]+)"\];$',
        re.MULTILINE,
    )
    branches: dict[str, list[tuple[str, str, str]]] = {
        diamond: [] for diamond in diamonds
    }

    for match in edge_pattern.finditer(body):
        source, target, label = match.group(2), match.group(3), match.group(4)
        if source in diamonds:
            branches[source].append((target, label, ""))

    for source, outgoing in branches.items():
        if len(outgoing) > 3:
            raise ValueError(
                f"Решение {source} имеет более трёх выходов; "
                "разделите его на несколько решений"
            )

        used_ports: set[str] = set()
        routed: list[tuple[str, str, str]] = []
        for target, label, _ in outgoing:
            normalized = label.strip().casefold()
            preferred = (
                "s"
                if normalized == "да"
                else "e"
                if normalized == "нет"
                else "s"
            )
            port = next(
                candidate
                for candidate in (preferred, "e", "w", "s")
                if candidate not in used_ports
            )
            used_ports.add(port)
            routed.append((target, label, port))
        branches[source] = routed

    def replace_edge(match: re.Match[str]) -> str:
        indent, source, target, label = match.groups()
        if source not in diamonds:
            return match.group(0)

        port = next(
            branch_port
            for branch_target, branch_label, branch_port in branches[source]
            if branch_target == target and branch_label == label
        )
        return (
            f'{indent}{source}:{port} -> {target}:n '
            f'[xlabel="{label}"];'
        )

    body = edge_pattern.sub(replace_edge, body)

    # A decision is entered from above. Outputs are explicitly assigned to the
    # lower and right vertices, as required by GOST 19.701-90, paragraph 4.2.4.
    for diamond in diamonds:
        body = re.sub(
            rf'->\s+{re.escape(diamond)}(?!:)(?=\s*(?:->|\[|;))',
            f"-> {diamond}:n",
            body,
        )

    return body.rstrip() + "\n"


def graph(
    title: str,
    body: str,
    *,
    nodesep: float = 0.62,
    ranksep: float = 0.72,
) -> str:
    body = route_decision_edges(normalize_terminators(body))
    return f'''digraph G {{
  graph [
    label="{title}",
    labelloc="t",
    labeljust="c",
    fontname="Arial",
    fontsize=18,
    rankdir=TB,
    splines=ortho,
    ordering=out,
    nodesep={nodesep},
    ranksep={ranksep},
    pad=0.28,
    margin=0.08,
    bgcolor="white",
    outputorder="edgesfirst",
    forcelabels=true
  ];
  node [
    shape=box,
    fontname="Arial",
    fontsize=12,
    color="black",
    fontcolor="black",
    penwidth=1.35,
    width=3.25,
    height=0.72,
    margin="0.16,0.10"
  ];
  edge [
    fontname="Arial",
    fontsize=11,
    color="black",
    fontcolor="black",
    penwidth=1.25,
    arrowsize=0.78,
    labelfloat=true
  ];

{body}
}}
'''


DIAGRAMS = {
    "01-user-authentication": graph(
        "Аутентификация пользователя по клиентскому сертификату",
        r'''
  start [shape=box, style="rounded", label="Начало\nОткрытие защищённого интерфейса"];
  certificate [shape=parallelogram, label="Браузер предъявляет\nклиентский сертификат"];
  validate [label="Проверить, что сертификат выдан доверенным центром,\nне просрочен и разрешён для входа в PAM"];
  cert_ok [shape=diamond, label="Сертификат\nдействителен?"];
  registry [label="Проверить состояние и привязку сертификата\nв реестре токенов и сертификатов"];
  registry_ok [shape=diamond, label="Сертификат активен\nи привязан?"];
  ldap [label="Найти пользователя в OpenLDAP\nпо идентификатору сертификата"];
  ldap_ok [shape=diamond, label="Запись пользователя\nнайдена?"];
  attrs [shape=parallelogram, label="Получить группы и атрибуты\nпользователя"];
  role [label="Проверить право доступа\nк выбранному интерфейсу"];
  role_ok [shape=diamond, label="Право подтверждено?"];
  allow [shape=parallelogram, label="Открыть интерфейс\nс актуальной ролью"];
  deny [label="Зафиксировать отказ\nв журнале аудита"];
  stop_ok [shape=box, style="rounded", label="Конец\nДоступ разрешён"];
  stop_deny [shape=box, style="rounded", label="Конец\nДоступ запрещён"];

  start -> certificate -> validate -> cert_ok;
  cert_ok -> registry [label="Да"];
  cert_ok -> deny [label="Нет"];
  registry -> registry_ok;
  registry_ok -> ldap [label="Да"];
  registry_ok -> deny [label="Нет"];
  ldap -> ldap_ok;
  ldap_ok -> attrs [label="Да"];
  ldap_ok -> deny [label="Нет"];
  attrs -> role -> role_ok;
  role_ok -> allow [label="Да"];
  role_ok -> deny [label="Нет"];
  allow -> stop_ok;
  deny -> stop_deny;
'''),
    "02-user-provisioning": graph(
        "Создание пользователя и назначение ресурсов",
        r'''
  start [shape=box, style="rounded", label="Начало\nАдминистратор открыл форму"];
  input [shape=parallelogram, label="Ввести идентификатор, Ф. И. О.\nи роль пользователя"];
  validate [label="Проверить формат и уникальность\nидентификатора"];
  valid [shape=diamond, label="Данные корректны?"];
  admin_role [shape=diamond, label="Выбрана роль\nсистемного администратора?"];
  resources [shape=parallelogram, label="Выбрать ресурсы\nи временные условия"];
  no_resources [label="Запретить назначение защищённых ресурсов\nадминистративной записи"];
  save_ldap [label="Создать запись пользователя\nи членство в группах OpenLDAP"];
  save_assignments [label="Сохранить назначения и условия\nв PostgreSQL"];
  saved [shape=diamond, label="Все изменения\nсохранены?"];
  rollback [label="Отменить неполное изменение\nи зафиксировать ошибку"];
  audit [label="Записать административное действие\nв журнал аудита"];
  token [label="Установить пользователю состояние\nожидания регистрации токена"];
  error [label="Отклонить создание\nбез изменения данных"];
  stop_ok [shape=box, style="rounded", label="Конец\nПользователь создан"];
  stop_error [shape=box, style="rounded", label="Конец\nСоздание отклонено"];

  start -> input -> validate -> valid;
  valid -> admin_role [label="Да"];
  valid -> error [label="Нет"];
  admin_role -> no_resources [label="Да"];
  admin_role -> resources [label="Нет"];
  no_resources -> save_ldap;
  resources -> save_ldap;
  save_ldap -> save_assignments -> saved;
  saved -> audit [label="Да"];
  saved -> rollback [label="Нет"];
  rollback -> error;
  audit -> token -> stop_ok;
  error -> stop_error;
'''),
    "03-resource-registration": graph(
        "Регистрация защищённого ресурса",
        r'''
  start [shape=box, style="rounded", label="Начало\nАдминистратор добавляет ресурс"];
  input [shape=parallelogram, label="Ввести код, название, URL, профиль,\nTTL, состояние и требование согласования"];
  credential [shape=parallelogram, label="Выбрать зарегистрированную\nуправляемую учётную запись"];
  validate [label="Проверить адрес, протокол, профиль\nконнектора и допустимую цель"];
  valid [shape=diamond, label="Параметры допустимы?"];
  critical [shape=diamond, label="Ресурс критический\nили административный?"];
  protect_approval [label="Включить обязательное согласование\nи заблокировать прямое изменение политики"];
  credential_merge [shape=point, width=0.01, height=0.01, label="", style=invis];
  credential_ok [shape=diamond, label="Ссылка на учётные данные\nдействительна?"];
  store [label="Сохранить метаданные и выбранное состояние\nресурса без значения секрета"];
  audit [label="Записать результат регистрации\nв журнал аудита"];
  error [label="Отклонить регистрацию\nбез сохранения секрета"];
  stop [shape=box, style="rounded", label="Конец"];

  start -> input -> credential -> validate -> valid;
  valid -> critical [label="Да"];
  valid -> error [label="Нет"];
  critical -> protect_approval [label="Да"];
  critical -> credential_merge [label="Нет"];
  protect_approval -> credential_merge;
  credential_merge -> credential_ok;
  credential_ok -> store [label="Да"];
  credential_ok -> error [label="Нет"];
  store -> audit;
  error -> audit;
  audit -> stop;
'''),
    "04-direct-resource-access": graph(
        "Получение доступа без согласования",
        r'''
  start [shape=box, style="rounded", label="Начало\nПользователь выбирает ресурс"];
  request [shape=parallelogram, label="Отправить запрос\nна создание доступа"];
  identity [label="Повторно проверить клиентский сертификат PAM,\nпользователя OpenLDAP, назначение и ресурс"];
  base_ok [shape=diamond, label="Базовые проверки\nпройдены?"];
  opa [label="Передать в OPA доверенный контекст:\nпользователь, ресурс, группы и время"];
  allowed [shape=diamond, label="OPA разрешил доступ?"];
  credential [label="Определить учётную запись, назначенную\nпользователю для выбранного ресурса"];
  vault [label="Получить из Vault логин и пароль\nназначенной учётной записи"];
  secret_ok [shape=diamond, label="Реквизиты получены?"];
  connect [label="Коннектор устанавливает\nсессию с целевым ресурсом"];
  connected [shape=diamond, label="Сессия создана?"];
  save [label="Сохранить session ID, TTL\nи непрозрачное состояние"];
  response [shape=parallelogram, label="Вернуть launch URL и срок\nбез передачи секрета"];
  deny [label="Зафиксировать безопасный отказ\nбез обращения к целевому ресурсу"];
  cleanup [label="Закрыть созданное соединение\nи очистить реквизиты из памяти"];
  audit_ok [label="Записать успешное создание сессии\nв журнал аудита"];
  audit_no [label="Записать отказ или ошибку\nв журнал аудита"];
  stop_ok [shape=box, style="rounded", label="Конец\nСессия доступна"];
  stop_no [shape=box, style="rounded", label="Конец\nДоступ не создан"];

  start -> request -> identity -> base_ok;
  base_ok -> opa [label="Да"];
  base_ok -> deny [label="Нет"];
  opa -> allowed;
  allowed -> credential [label="Да"];
  allowed -> deny [label="Нет"];
  credential -> vault;
  vault -> secret_ok;
  secret_ok -> connect [label="Да"];
  secret_ok -> cleanup [label="Нет"];
  connect -> connected;
  connected -> save [label="Да"];
  connected -> cleanup [label="Нет"];
  save -> audit_ok -> response -> stop_ok;
  cleanup -> audit_no -> stop_no;
  deny -> audit_no;
'''),
    "05-approved-resource-access": graph(
        "Получение доступа с обязательным согласованием",
        r'''
  start [shape=box, style="rounded", label="Начало\nПользователь выбирает защищённый ресурс"];
  reason [shape=parallelogram, label="Ввести рабочее обоснование"];
  precheck [label="Проверить сертификат, OpenLDAP, назначение,\nресурс, сеть, время и OPA"];
  precheck_ok [shape=diamond, label="Предварительные проверки\nпройдены?"];
  create [label="Создать заявку PENDING\nбез обращения к Vault"];
  decision [shape=record, label=" |Согласование заявки\n(схема 06)| "];
  approved [shape=diamond, label="Заявка одобрена\nи не просрочена?"];
  activate [shape=parallelogram, label="Пользователь нажимает\n«Получить доступ»"];
  recheck [label="Повторить все проверки\nв актуальном контексте"];
  recheck_ok [shape=diamond, label="Условия по-прежнему\nвыполнены?"];
  consume [label="Атомарно перевести разрешение\nAPPROVED → CONSUMED"];
  consume_ok [shape=diamond, label="Разрешение использовано\nпервый раз?"];
  create_session [shape=record, label=" |Создать целевую сессию\nпо схеме 04| "];
  audit_ok [label="Записать использование разрешения\nи создание сессии в аудит"];
  audit_no [label="Записать отказ, отзыв или истечение\nв журнал аудита"];
  deny [label="Отклонить создание доступа\nили использование разрешения"];
  stop_ok [shape=box, style="rounded", label="Конец\nСессия создана"];
  stop_no [shape=box, style="rounded", label="Конец\nДоступ не создан"];

  start -> reason -> precheck -> precheck_ok;
  precheck_ok -> create [label="Да"];
  precheck_ok -> deny [label="Нет"];
  create -> decision -> approved;
  approved -> activate [label="Да"];
  approved -> deny [label="Нет"];
  activate -> recheck -> recheck_ok;
  recheck_ok -> consume [label="Да"];
  recheck_ok -> deny [label="Нет"];
  consume -> consume_ok;
  consume_ok -> create_session [label="Да"];
  consume_ok -> deny [label="Нет"];
  create_session -> audit_ok -> stop_ok;
  deny -> audit_no -> stop_no;
'''),
    "06-approval-decision": graph(
        "Принятие решения согласующим",
        r'''
  start [shape=box, style="rounded", label="Начало\nСогласующий открывает консоль"];
  load [shape=parallelogram, label="Загрузить заявку, инициатора, ресурс,\nобоснование и текущий статус"];
  pending [shape=diamond, label="Статус PENDING\nи срок не истёк?"];
  self [shape=diamond, label="Инициатор отличается\nот согласующего?"];
  review [label="Оценить контекст и обоснование"];
  choose [shape=diamond, label="Решение согласующего"];
  approve [label="Установить APPROVED\nи ограниченный срок использования"];
  reject [label="Установить REJECTED"];
  conflict [label="Не применять недопустимое\nили утратившее актуальность решение"];
  audit_approve [label="Записать одобрение, время, объект\nи инициатора в аудит"];
  audit_reject [label="Записать отклонение, время, объект\nи инициатора в аудит"];
  audit_conflict [label="Записать неприменённое решение\nи причину в аудит"];
  stop_approve [shape=box, style="rounded", label="Конец\nЗаявка одобрена"];
  stop_reject [shape=box, style="rounded", label="Конец\nЗаявка отклонена"];
  stop_no [shape=box, style="rounded", label="Конец\nРешение не применено"];

  start -> load;
  load -> pending;
  pending -> self [label="Да"];
  pending -> conflict [label="Нет"];
  self -> review [label="Да"];
  self -> conflict [label="Нет"];
  review -> choose;
  choose -> approve [label="Одобрить"];
  choose -> reject [label="Отклонить"];
  approve -> audit_approve -> stop_approve;
  reject -> audit_reject -> stop_reject;
  conflict -> audit_conflict -> stop_no;
'''),
    "07-session-revalidation": graph(
        "Повторная проверка и прекращение сессии",
        r'''
  start [shape=box, style="rounded", label="Начало\nОткрытие сессии или окончание периода кэша"];
  load [label="Загрузить сессию по непрозрачному\nидентификатору"];
  exists [shape=diamond, label="Сессия существует\nи принадлежит сертификату?"];
  checks [label="Проверить токен, сертификат, OpenLDAP,\nназначение, ресурс, время и OPA"];
  ttl [shape=diamond, label="TTL не истёк\nи все проверки успешны?"];
  continue_session [shape=parallelogram, label="Разрешить продолжение\nи назначить следующую проверку"];
  reason [label="Определить причину завершения:\nTTL, отзыв, запрет или отключение"];
  close [label="Закрыть соединение коннектора\nс целевым ресурсом"];
  credentials [label="Отозвать или удалить временные\nреквизиты доступа"];
  status [label="Установить CLOSED или EXPIRED\nи сделать launch URL недействительным"];
  audit [label="Записать причину завершения\nв журнал аудита"];
  absent [label="Завершить запрос\nбез изменения состояния"];
  stop_continue [shape=box, style="rounded", label="Конец\nРабота продолжается"];
  stop_close [shape=box, style="rounded", label="Конец\nСессия прекращена"];

  start -> load -> exists;
  exists -> checks [label="Да"];
  exists -> absent [label="Нет"];
  checks -> ttl;
  ttl -> continue_session [label="Да"];
  ttl -> reason [label="Нет"];
  reason -> close;
  close -> credentials -> status -> audit -> stop_close;
  continue_session -> stop_continue;
  absent -> stop_close;
'''),
    "08-credential-rotation": graph(
        "Безопасная смена управляемых учётных данных",
        r'''
  start [shape=box, style="rounded", label="Начало\nЗапущена смена учётных данных"];
  supported [shape=diamond, label="Автоматическая смена\nподдерживается?"];
  precheck [shape=diamond, label="Ресурс, учётная запись и хранилище\nготовы к изменению?"];
  lock [label="Отключить ресурс и закрыть\nдействующие сеансы"];
  new_secret [label="Создать новый пароль\nи применить его в ресурсе"];
  target_ok [shape=diamond, label="Ресурс принял\nновый пароль?"];
  vault_ok [shape=diamond, label="Новый пароль сохранён\nв защищённом хранилище?"];
  success [label="Удалить временные данные, восстановить\nдоступность ресурса и записать успех"];
  rollback [label="Вернуть прежний пароль\nв ресурсе"];
  rollback_ok [shape=diamond, label="Откат подтверждён?"];
  rolled_back [label="Удалить временные данные, восстановить доступность\nи записать возврат прежнего пароля"];
  out_of_sync [label="Оставить ресурс отключённым\nи потребовать восстановление"];
  safe_fail [label="Завершить без изменения пароля\nи записать причину отказа"];
  manual [label="Отклонить автоматическую смену;\nпотребовать ручное изменение"];
  stop [shape=box, style="rounded", label="Конец"];

  start -> supported;
  supported -> precheck [label="Да"];
  supported -> manual [label="Нет"];
  precheck -> lock [label="Да"];
  precheck -> safe_fail [label="Нет"];
  lock -> new_secret;
  new_secret -> target_ok;
  target_ok -> vault_ok [label="Да"];
  target_ok -> rollback [label="Нет"];
  vault_ok -> success [label="Да"];
  vault_ok -> rollback [label="Нет"];
  rollback -> rollback_ok;
  rollback_ok -> rolled_back [label="Да"];
  rollback_ok -> out_of_sync [label="Нет"];
  success -> stop;
  rolled_back -> stop;
  out_of_sync -> stop;
  safe_fail -> stop;
  manual -> stop;
''', nodesep=0.50, ranksep=0.56),
    "09-hardware-token-enrollment": graph(
        "Регистрация и привязка аппаратного токена",
        r'''
  start [shape=box, style="rounded", label="Начало\nАдминистратор создаёт заявку для пользователя"];
  approval [shape=record, label=" |Согласовать заявку\nпо схеме 06| "];
  approved [shape=diamond, label="Заявка одобрена?"];
  agent [shape=record, label=" |Разрешить работу программы регистрации\nпо схеме 10| "];
  agent_ok [shape=diamond, label="Программа получила разрешение\nдля этой заявки?"];
  select_token [shape=parallelogram, label="Выбрать токен будущего владельца\nотдельно от токена администратора"];
  create_key [label="Создать в выбранном токене\nнеэкспортируемую ключевую пару"];
  csr [shape=parallelogram, label="Сформировать запрос на сертификат\nи передать сведения об устройстве"];
  csr_ok [shape=diamond, label="Запрос и физический токен\nдопустимы?"];
  sign [label="Удостоверяющий центр выпускает\nклиентский сертификат"];
  install [label="Установить сертификат\nна аппаратный токен"];
  challenge [label="Подписать проверочное сообщение\nи проверить подпись"];
  proof_ok [shape=diamond, label="Владение ключом\nподтверждено?"];
  replacement [shape=diamond, label="Вид регистрации:\nпервичная, повторная\nили замена?"];
  repeat_route [shape=point, width=0.01, height=0.01, label="", style=invis];
  replace_route [shape=point, width=0.01, height=0.01, label="", style=invis];
  replace_old [label="Закрыть сеансы владельца и отметить\nпрежние токены как заменённые"];
  pending [label="Перевести новый токен в ожидание\nпервого входа и передать владельцу"];
  login_ok [shape=diamond, label="Первый вход с сертификатом токена\nуспешен?"];
  wait_login [label="Оставить токен в ожидании\nдо следующей попытки входа"];
  active [label="Разрешить использование токена\nи записать событие в журнал"];
  fail [label="Завершить заявку\nбез действующей привязки"];
  stop [shape=box, style="rounded", label="Конец"];

  start -> approval -> approved;
  approved -> agent [label="Да"];
  approved -> fail [label="Нет"];
  agent -> agent_ok;
  agent_ok -> select_token [label="Да"];
  agent_ok -> fail [label="Нет"];
  select_token -> create_key -> csr -> csr_ok;
  csr_ok -> sign [label="Да"];
  csr_ok -> fail [label="Нет"];
  sign -> install -> challenge -> proof_ok;
  proof_ok -> replacement [label="Да"];
  proof_ok -> fail [label="Нет"];
  replacement:w -> repeat_route:n [xlabel="Повторная"];
  replacement:e -> replace_route:n [xlabel="Замена"];
  replacement:s -> pending:n [xlabel="Первичная"];
  repeat_route -> replace_old:n;
  replace_route -> replace_old:n;
  replace_old -> pending;
  pending -> login_ok;
  login_ok -> active [label="Да"];
  login_ok -> wait_login [label="Нет"];
  active -> stop;
  wait_login -> stop;
  fail -> stop;

  { rank=same; repeat_route; replace_route; }
  { rank=same; pending; fail; }
''', nodesep=0.48, ranksep=0.54),
    "10-enrollment-agent-installation": graph(
        "Авторизация службы регистрации аппаратных токенов на административном компьютере",
        r'''
  start [shape=box, style="rounded", label="Начало\nАдминистратор выбирает одобренную заявку токена"];
  ticket_request [shape=parallelogram, label="Запросить билет для выбранной\nзаявки регистрации токена"];
  eligible [label="Проверить статус APPROVED\nи администратора-инициатора"];
  eligible_ok [shape=diamond, label="Билет разрешено\nвыпустить?"];
  ticket [label="Выпустить одноразовый билет на 10 минут\nи сохранить только SHA-256-хэш"];
  run [shape=parallelogram, label="Передать Agent UUID заявки\nи одноразовый билет"];
  validate [label="Проверить UUID, билет, срок,\nсостояние заявки и число попыток"];
  valid [shape=diamond, label="Билет действителен\nдля этой заявки?"];
  authorize [label="Выдать Agent задание, ограниченное\nодной заявкой и одним пользователем"];
  failed_attempt [label="Увеличить счётчик попыток;\nпри пятой ошибке заблокировать билет"];
  audit_ok [label="Записать выпуск билета\nи авторизацию Agent в аудит"];
  audit_no [label="Записать причину отказа\nв журнал аудита"];
  stop_ok [shape=box, style="rounded", label="Конец\nAgent авторизован для заявки"];
  stop_no [shape=box, style="rounded", label="Конец\nAgent не авторизован"];

  start -> ticket_request;
  ticket_request -> eligible -> eligible_ok;
  eligible_ok -> ticket [label="Да"];
  eligible_ok -> audit_no [label="Нет"];
  ticket -> run -> validate -> valid;
  valid -> authorize [label="Да"];
  valid -> failed_attempt [label="Нет"];
  authorize -> audit_ok -> stop_ok;
  failed_attempt -> audit_no;
  audit_no -> stop_no;
'''),
    "11a-software-certificate-issuance": graph(
        "Выпуск программного клиентского сертификата",
        r'''
  start [shape=box, style="rounded", label="Начало\nАдминистратор открывает форму выпуска"];
  issue_input [shape=parallelogram, label="Выбрать пользователя, срок 30–825 дней\nи пароль PFX с подтверждением"];
  validate [label="Проверить пользователя, срок\nи требования к паролю PFX"];
  input_ok [shape=diamond, label="Введённые данные\nкорректны?"];
  token_check [shape=diamond, label="У пользователя отсутствует\nаппаратный токен?"];
  issue [label="Выпустить клиентский сертификат\nи сформировать PFX"];
  issued [shape=diamond, label="Выпуск сертификата\nзавершён успешно?"];
  deliver [shape=parallelogram, label="Передать PFX оператору;\nпароль не сохранять"];
  audit_ok [label="Записать успешный выпуск\nв журнал аудита"];
  reject [label="Отклонить выпуск\nбез создания сертификата"];
  audit_no [label="Записать причину отказа\nв журнал аудита"];
  stop_ok [shape=box, style="rounded", label="Конец\nPFX передан оператору"];
  stop_no [shape=box, style="rounded", label="Конец\nСертификат не выпущен"];

  start -> issue_input -> validate -> input_ok;
  input_ok -> token_check [label="Да"];
  input_ok -> reject [label="Нет"];
  token_check -> issue [label="Да"];
  token_check -> reject [label="Нет"];
  issue -> issued;
  issued -> deliver [label="Да"];
  issued -> reject [label="Нет"];
  deliver -> audit_ok -> stop_ok;
  reject -> audit_no -> stop_no;
'''),
    "11b-software-certificate-status": graph(
        "Изменение состояния программного сертификата",
        r'''
  start [shape=box, style="rounded", label="Начало\nАдминистратор выбирает сертификат и операцию"];
  load [label="Загрузить действующий сертификат"];
  current [shape=diamond, label="Это другой сертификат, не используемый\nтекущей административной сессией?"];
  allowed [shape=diamond, label="Операция допустима\nдля текущего статуса?"];
  status [shape=diamond, label="Приостановить сертификат?"];
  restore_choice [shape=diamond, label="Восстановить сертификат?"];
  suspend [label="Установить SUSPENDED\nи закрыть связанные сессии"];
  restore [label="Восстановить ACTIVE"];
  revoke [label="Установить REVOKED необратимо\nи сохранить запись отзыва"];
  remove_file [label="Удалить публичный файл\nотозванного сертификата"];
  audit_status [label="Записать изменение состояния\nв журнал аудита"];
  audit_revoke [label="Записать окончательный отзыв\nв журнал аудита"];
  reject [label="Отклонить изменение состояния\nбез изменения сертификата"];
  audit_no [label="Записать неприменённую операцию\nи причину в аудит"];
  stop_ok [shape=box, style="rounded", label="Конец\nСостояние изменено"];
  stop_no [shape=box, style="rounded", label="Конец\nСостояние не изменено"];

  start -> load -> current;
  current -> allowed [label="Да"];
  current -> reject [label="Нет"];
  allowed -> status [label="Да"];
  allowed -> reject [label="Нет"];
  status -> suspend [label="Да"];
  status -> restore_choice [label="Нет"];
  restore_choice -> restore [label="Да"];
  restore_choice -> revoke [label="Нет"];
  suspend -> audit_status -> stop_ok;
  restore -> audit_status;
  revoke -> audit_revoke -> remove_file -> stop_ok;
  reject -> audit_no -> stop_no;
'''),
    "12-audit-event-recording": graph(
        "Регистрация события и контроль целостности аудита",
        r'''
  start [shape=box, style="rounded", label="Начало\nКомпонент формирует событие"];
  normalize [label="Нормализовать тип, время, инициатора,\nобъект, результат и correlation ID"];
  secrets [shape=diamond, label="Событие содержит пароль, токен,\nзакрытый ключ или cookie?"];
  remove [label="Удалить секретные значения; для SQL\nсохранить тип операции и хэш"];
  begin [label="Начать транзакцию append-only\nи заблокировать вершину цепочки"];
  previous [shape=parallelogram, label="Получить хэш предыдущей записи"];
  hash [label="Вычислить SHA-256 от предыдущего хэша\nи канонического события"];
  append [label="Добавить новую запись\nи обновить вершину цепочки"];
  stored [shape=diamond, label="Транзакция сохранена?"];
  checkpoint [shape=diamond, label="Требуется внешняя\nконтрольная точка?"];
  sign [label="Подписать вершину через Vault Transit\nи передать независимому получателю"];
  success [shape=parallelogram, label="Подтвердить регистрацию события"];
  required [shape=diamond, label="Аудит обязателен\nдля исходной операции?"];
  fail_closed [label="Запретить исходную операцию\nпо принципу безопасного отказа"];
  error [label="Зафиксировать техническую ошибку\nв доступном резервном канале"];
  stop [shape=box, style="rounded", label="Конец"];

  start -> normalize -> secrets;
  secrets -> remove [label="Да"];
  secrets -> begin [label="Нет"];
  remove -> begin;
  begin -> previous -> hash -> append -> stored;
  stored -> checkpoint [label="Да"];
  stored -> required [label="Нет"];
  checkpoint -> sign [label="Да"];
  checkpoint -> success [label="Нет"];
  sign -> success -> stop;
  required -> fail_closed [label="Да"];
  required -> error [label="Нет"];
  fail_closed -> error -> stop;
'''),
    "13-protected-approval-policy-change": graph(
        "Изменение защищённой политики согласования",
        r'''
  start [shape=box, style="rounded", label="Начало\nАдминистратор меняет требование согласования"];
  protected [shape=diamond, label="Политика защищена\nнезависимым решением?"];
  direct [label="Сохранить новое значение\nдля последующих запросов"];
  reason [shape=parallelogram, label="Указать требуемое состояние\nи обоснование изменения"];
  request [label="Создать отдельную заявку PENDING\nна изменение политики"];
  cancelled [shape=diamond, label="Инициатор отзывает\nзаявку?"];
  cancel [label="Установить статус CANCELLED\nи сохранить прежнюю политику"];
  approval [shape=record, label=" |Согласовать заявку\nпо схеме 06| "];
  approved [shape=diamond, label="Изменение одобрено?"];
  apply [label="Атомарно применить новое значение,\nзакрыть старые сессии и записать аудит"];
  unchanged [label="Сохранить прежнее значение политики"];
  audit_direct [label="Записать инициатора и новое значение\nполитики в журнал аудита"];
  audit_unchanged [label="Записать отклонение изменения\nв журнал аудита"];
  audit_cancel [label="Записать отзыв заявки\nв журнал аудита"];
  stop_direct [shape=box, style="rounded", label="Конец\nПолитика изменена"];
  stop_apply [shape=box, style="rounded", label="Конец\nПолитика изменена"];
  stop_no [shape=box, style="rounded", label="Конец\nПолитика не изменена"];

  start -> protected;
  protected -> direct [label="Нет"];
  protected -> reason [label="Да"];
  direct -> audit_direct -> stop_direct;
  reason -> request -> cancelled;
  cancelled -> cancel [label="Да"];
  cancelled -> approval [label="Нет"];
  cancel -> audit_cancel -> stop_no;
  approval -> approved;
  approved -> apply [label="Да"];
  approved -> unchanged [label="Нет"];
  apply -> stop_apply;
  unchanged -> audit_unchanged -> stop_no;
'''),
    "14-token-setup-new-computer": graph(
        "Настройка аппаратного токена на новом компьютере",
        r'''
  start [shape=box, style="rounded", label="Начало\nК компьютеру подключён аппаратный токен пользователя"];
  select [shape=parallelogram, label="Выбрать токен, который требуется\nнастроить на этом компьютере"];
  identify [label="Передать серверу сведения,\nпозволяющие распознать токен"];
  registered [shape=diamond, label="Токен зарегистрирован в системе\nи разрешён к использованию?"];
  prove [label="Подтвердить использование токена;\nпри необходимости ввести ПИН-код"];
  authentic [shape=diamond, label="Сервер подтвердил\nподлинность токена?"];
  receive [label="Получить с сервера сертификат,\nвыданный этому токену"];
  certificate_ok [shape=diamond, label="Сертификат принадлежит\nподключённому токену?"];
  install [label="Установить сертификат для текущего пользователя\nи связать его с аппаратным токеном"];
  ready [shape=diamond, label="Токен и сертификат готовы\nдля входа в систему?"];
  rollback [label="Удалить вспомогательные сертификаты,\nдобавленные при неудачной настройке"];
  stop_ok [shape=box, style="rounded", label="Конец\nТокен готов к использованию на этом компьютере"];
  stop_no [shape=box, style="rounded", label="Конец\nНастройка не завершена"];

  start -> select -> identify -> registered;
  registered -> prove [label="Да"];
  registered -> stop_no [label="Нет"];
  prove -> authentic;
  authentic -> receive [label="Да"];
  authentic -> stop_no [label="Нет"];
  receive -> certificate_ok;
  certificate_ok -> install [label="Да"];
  certificate_ok -> rollback [label="Нет"];
  install -> ready;
  ready -> stop_ok [label="Да"];
  ready -> rollback [label="Нет"];
  rollback -> stop_no;
'''),
    "15-hardware-token-lifecycle": graph(
        "Управление жизненным циклом аппаратного токена",
        r'''
  start [shape=box, style="rounded", label="Начало\nАдминистратор выбирает токен и операцию"];
  reenrollment [shape=diamond, label="Повторная регистрация\nили замена?"];
  enroll [shape=record, label=" |Выполнить регистрацию или замену\nпо схеме 09| "];
  enroll_result [shape=diamond, label="Как завершилась\nрегистрация?"];
  replacement_result [label="Прежние токены при наличии заменены;\nновый токен действует"];
  pending_result [label="Прежние токены при наличии заменены;\nновый токен ожидает первого входа"];
  load [label="Найти токен и определить\nего состояние"];
  found [shape=diamond, label="Токен найден?"];
  allowed [shape=diamond, label="Операция допустима\nдля состояния токена?"];
  operation [shape=diamond, label="Какая операция\nвыбрана?"];
  suspend [label="Закрыть сеансы владельца, приостановить токен\nи записать событие в журнал"];
  restore [label="Закрыть сеансы владельца, восстановить токен\nи записать событие в журнал"];
  revoke [label="Закрыть сеансы владельца, отозвать токен\nи записать событие в журнал"];
  updated [shape=diamond, label="Изменение состояния\nсохранено?"];
  reject [label="Отклонить операцию\nбез изменения состояния токена"];
  failed [label="Сохранить прежнее состояние токена;\nранее закрытые сеансы не восстанавливать"];
  stop [shape=box, style="rounded", label="Конец"];

  start -> reenrollment;
  reenrollment -> enroll [label="Да"];
  reenrollment -> load [label="Нет"];
  enroll -> enroll_result;
  enroll_result:w -> replacement_result:n [xlabel="Действует"];
  enroll_result:s -> pending_result:n [xlabel="Ожидает входа"];
  enroll_result:e -> failed:n [xlabel="Не завершена"];
  replacement_result -> stop;
  pending_result -> stop;
  load -> found;
  found -> allowed [label="Да"];
  found -> reject [label="Нет"];
  allowed -> operation [label="Да"];
  allowed -> reject [label="Нет"];
  operation:w -> suspend:n [xlabel="Приостановить"];
  operation:s -> restore:n [xlabel="Восстановить"];
  operation:e -> revoke:n [xlabel="Отозвать"];
  suspend -> updated;
  restore -> updated;
  revoke -> updated;
  updated -> stop [label="Да"];
  updated -> failed [label="Нет"];
  reject -> stop;
  failed -> stop;
'''),
}


README = """# Блок-схемы процессов менеджера паролей

Схемы подготовлены по ГОСТ 19.701-90, ГОСТ 19.002-80 и ГОСТ 19.003-80. Основное направление потока - сверху вниз и слева направо. Все линии потока параллельны сторонам листа, каждый излом выполнен под углом 90 градусов, пересечения сведены к минимуму. Текст внутри символов расположен горизонтально, длинные процессы разделены на самостоятельные схемы.

Вход в символ решения выполняется сверху. Положительная ветвь «Да» выходит снизу, альтернативная ветвь «Нет» - справа; подпись результата находится непосредственно у соответствующей линии. Ветви с другими значениями подписываются по смыслу условия. Каждая схема имеет ровно один символ «Конец», к которому сходятся все итоговые состояния процесса.

## Форматы

- `*.svg` - основной векторный формат для вставки в ВКР.
- `*.png` - растровая копия повышенного разрешения для предварительного просмотра.
- `*.dot` - редактируемый исходник Graphviz.

## Перечень схем

1. [Аутентификация пользователя](01-user-authentication.svg) - клиентский сертификат и определение роли.
2. [Создание пользователя](02-user-provisioning.svg) - учётная запись и назначение ресурсов.
3. [Регистрация ресурса](03-resource-registration.svg) - проверка и сохранение защищённого ресурса.
4. [Доступ без согласования](04-direct-resource-access.svg) - OPA, Vault и создание целевой сессии.
5. [Доступ с согласованием](05-approved-resource-access.svg) - заявка, повторная проверка и одноразовое разрешение.
6. [Решение согласующего](06-approval-decision.svg) - независимое одобрение или отклонение заявки.
7. [Повторная проверка сессии](07-session-revalidation.svg) - продолжение или принудительное прекращение.
8. [Ротация учётных данных](08-credential-rotation.svg) - смена секрета, откат и восстановление.
9. [Регистрация аппаратного токена](09-hardware-token-enrollment.svg) - выпуск и активация сертификата.
10. [Авторизация службы регистрации аппаратных токенов](10-enrollment-agent-installation.svg) - одноразовая авторизация административного компьютера для конкретной заявки.
11а. [Выпуск программного сертификата](11a-software-certificate-issuance.svg) - проверка пользователя и безопасная передача PFX.
11б. [Изменение состояния программного сертификата](11b-software-certificate-status.svg) - приостановка, восстановление или окончательный отзыв.
12. [Регистрация события аудита](12-audit-event-recording.svg) - append-only запись и цепочка целостности.
13. [Изменение политики согласования](13-protected-approval-policy-change.svg) - защищённое изменение правила ресурса с возможностью отзыва заявки инициатором.
14. [Настройка аппаратного токена на новом компьютере](14-token-setup-new-computer.svg) - выбор токена, проверка его регистрации и подлинности, получение и установка выданного ему сертификата.
15. [Управление жизненным циклом аппаратного токена](15-hardware-token-lifecycle.svg) - приостановка, восстановление, отзыв, повторная регистрация и замена.

## Условные обозначения

- скруглённый прямоугольник - начало или конец процесса;
- прямоугольник - операция;
- ромб - условие или решение;
- параллелограмм - ввод или вывод данных;
- прямоугольник с дополнительными вертикальными линиями - предопределённый процесс, описанный в другой схеме.

Файлы можно перегенерировать командой:

```powershell
python docs/flowcharts/generate_flowcharts.py
```
"""


def render_policy_change_png(path: Path) -> None:
    """Render diagram 13 with fixed GOST-oriented orthogonal routing."""
    from PIL import Image, ImageDraw, ImageFont

    image = Image.new("RGB", (2200, 3000), "white")
    draw = ImageDraw.Draw(image)
    font_path = Path("C:/Windows/Fonts/arial.ttf")
    title_font = ImageFont.truetype(str(font_path), 42)
    body_font = ImageFont.truetype(str(font_path), 29)
    branch_font = ImageFont.truetype(str(font_path), 25)

    def centered_text(box: tuple[int, int, int, int], text: str, font=body_font) -> None:
        left, top, right, bottom = box
        text_box = draw.multiline_textbbox(
            (0, 0), text, font=font, align="center", spacing=7
        )
        width = text_box[2] - text_box[0]
        height = text_box[3] - text_box[1]
        draw.multiline_text(
            ((left + right - width) / 2, (top + bottom - height) / 2 - text_box[1]),
            text,
            fill="black",
            font=font,
            align="center",
            spacing=7,
        )

    def arrow(points: list[tuple[int, int]]) -> None:
        draw.line(points, fill="black", width=4, joint="curve")
        (x1, y1), (x2, y2) = points[-2], points[-1]
        size = 16
        if x1 == x2 and y2 > y1:
            head = [(x2, y2), (x2 - size, y2 - 2 * size), (x2 + size, y2 - 2 * size)]
        elif x1 == x2 and y2 < y1:
            head = [(x2, y2), (x2 - size, y2 + 2 * size), (x2 + size, y2 + 2 * size)]
        elif y1 == y2 and x2 > x1:
            head = [(x2, y2), (x2 - 2 * size, y2 - size), (x2 - 2 * size, y2 + size)]
        else:
            head = [(x2, y2), (x2 + 2 * size, y2 - size), (x2 + 2 * size, y2 + size)]
        draw.polygon(head, fill="black")

    def box(bounds: tuple[int, int, int, int], text: str) -> None:
        draw.rectangle(bounds, outline="black", width=4)
        centered_text(bounds, text)

    def rounded(bounds: tuple[int, int, int, int], text: str) -> None:
        draw.rounded_rectangle(bounds, radius=34, outline="black", width=4)
        centered_text(bounds, text)

    def double_box(bounds: tuple[int, int, int, int], text: str) -> None:
        draw.rectangle(bounds, outline="black", width=4)
        inset = 10
        draw.rectangle(
            (bounds[0] + inset, bounds[1] + inset, bounds[2] - inset, bounds[3] - inset),
            outline="black",
            width=3,
        )
        centered_text(bounds, text)

    def decision(center: tuple[int, int], radius: tuple[int, int], text: str) -> None:
        x, y = center
        rx, ry = radius
        polygon = [(x, y - ry), (x + rx, y), (x, y + ry), (x - rx, y)]
        draw.polygon(polygon, fill="white", outline="black", width=4)
        centered_text((x - rx, y - ry, x + rx, y + ry), text)

    def input_box(bounds: tuple[int, int, int, int], text: str) -> None:
        left, top, right, bottom = bounds
        skew = 90
        polygon = [
            (left + skew, top),
            (right, top),
            (right - skew, bottom),
            (left, bottom),
        ]
        draw.polygon(polygon, fill="white", outline="black", width=4)
        centered_text(bounds, text)

    title = "Изменение защищённой политики согласования"
    title_box = draw.textbbox((0, 0), title, font=title_font)
    draw.text(((2200 - title_box[2]) / 2, 45), title, fill="black", font=title_font)

    # Lines are drawn before symbols so every connection visibly terminates at a border.
    arrow([(1100, 260), (1100, 320)])
    arrow([(680, 440), (500, 440), (500, 650)])
    arrow([(1520, 440), (1750, 440), (1750, 650)])
    arrow([(500, 820), (500, 930)])
    arrow([(500, 1050), (500, 1170)])
    arrow([(500, 1300), (500, 1390)])
    arrow([(140, 1500), (70, 1500), (70, 1660), (400, 1660), (400, 1750)])
    arrow([(860, 1500), (1200, 1500), (1200, 1750)])
    arrow([(400, 1890), (400, 2250)])
    arrow([(1200, 1890), (1200, 2050)])
    arrow([(1200, 2190), (1200, 2250)])
    arrow([(1750, 790), (1750, 930)])
    arrow([(1750, 1050), (1750, 1170)])
    arrow([(400, 2370), (400, 2580), (900, 2580), (900, 2700)])
    arrow([(1200, 2370), (1200, 2700)])
    arrow([(1750, 1290), (1750, 2580), (1300, 2580), (1300, 2700)])

    rounded((750, 130, 1450, 260), "Начало\nАдминистратор меняет требование согласования")
    decision((1100, 440), (420, 120), "Политика защищена\nнезависимым решением?")
    input_box((150, 650, 850, 820), "Указать требуемое состояние\nи обоснование изменения")
    box((200, 930, 800, 1050), "Создать отдельную заявку PENDING\nна изменение политики")
    double_box((220, 1170, 780, 1300), "Согласовать заявку\nпо схеме 06")
    decision((500, 1500), (360, 110), "Изменение одобрено?")
    box((100, 1750, 700, 1890), "Атомарно применить новое значение,\nзакрыть старые сессии и записать аудит")
    box((900, 1750, 1500, 1890), "Сохранить прежнее значение политики")
    box((900, 2050, 1500, 2190), "Записать отклонение изменения\nв журнал аудита")
    box((100, 2250, 700, 2370), "Политика изменена")
    box((900, 2250, 1500, 2370), "Политика не изменена")
    box((1450, 650, 2050, 790), "Сохранить новое значение\nдля последующих запросов")
    box((1450, 930, 2050, 1050), "Записать инициатора и новое значение\nполитики в журнал аудита")
    box((1450, 1170, 2050, 1290), "Политика изменена")
    rounded((800, 2700, 1400, 2820), "Конец")

    draw.text((625, 395), "Да", fill="black", font=branch_font, anchor="ra")
    draw.text((1575, 395), "Нет", fill="black", font=branch_font, anchor="la")
    draw.text((125, 1455), "Да", fill="black", font=branch_font, anchor="ra")
    draw.text((875, 1455), "Нет", fill="black", font=branch_font, anchor="la")

    image.save(path, format="PNG", dpi=(180, 180))


def main() -> None:
    dot = shutil.which("dot")
    if not dot:
        raise SystemExit("Graphviz dot не найден")

    ROOT.mkdir(parents=True, exist_ok=True)
    for name, source in DIAGRAMS.items():
        dot_path = ROOT / f"{name}.dot"
        svg_path = ROOT / f"{name}.svg"
        png_path = ROOT / f"{name}.png"
        dot_path.write_text(source, encoding="utf-8")
        subprocess.run(
            [dot, "-Tsvg", str(dot_path), "-o", str(svg_path)],
            check=True,
        )
        subprocess.run(
            [dot, "-Tpng", "-Gdpi=180", str(dot_path), "-o", str(png_path)],
            check=True,
        )
    (ROOT / "README.md").write_text(README, encoding="utf-8")


if __name__ == "__main__":
    main()
