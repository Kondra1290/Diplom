import type { FormEventHandler } from "react";

import { ScrollableTable } from "./TablePagination";
import type { AuditLogSummary } from "./app-model";

interface AuditLogPanelProps {
  logs: AuditLogSummary[];
  visibleLogs: AuditLogSummary[];
  offset: number;
  pageSize: number;
  hasNextPage: boolean;
  error?: string;
  actorFilter: string;
  setActorFilter: (value: string) => void;
  eventFilter: string;
  setEventFilter: (value: string) => void;
  resultFilter: string;
  setResultFilter: (value: string) => void;
  fromFilter: string;
  setFromFilter: (value: string) => void;
  toFilter: string;
  setToFilter: (value: string) => void;
  applyFilters: FormEventHandler<HTMLFormElement>;
  refreshAudit: (offset?: number) => Promise<void>;
}

const AUDIT_EVENT_LABELS: Record<string, string> = {
  USER_LOGIN_SUCCEEDED: "Успешный вход",
  USER_LOGIN_FAILED: "Ошибка входа",
  ACCESS_REQUEST_CREATED: "Запрос доступа создан",
  LDAP_IDENTITY_RESOLVED: "Пользователь найден",
  LDAP_IDENTITY_FAILED: "Ошибка поиска пользователя",
  OPA_ALLOW: "Доступ разрешён",
  OPA_DENY: "Доступ запрещён",
  OPA_ERROR: "Ошибка проверки политики",
  VAULT_READ_SUCCESS: "Секрет получен",
  VAULT_READ_FAILED: "Ошибка получения секрета",
  TARGET_AUTH_STARTED: "Вход в ресурс начат",
  TARGET_AUTH_SUCCESS: "Вход в ресурс выполнен",
  TARGET_AUTH_FAILED: "Ошибка входа в ресурс",
  SESSION_OPENED: "Сессия открыта",
  SESSION_CLOSED: "Сессия закрыта",
  SESSION_EXPIRED: "Сессия истекла",
  CLIENT_CERTIFICATE_REVOKED: "Сертификат отозван",
  CLIENT_CERTIFICATE_SUSPENDED: "Сертификат приостановлен",
  CLIENT_CERTIFICATE_RESTORED: "Сертификат восстановлен",
  CLIENT_CERTIFICATE_ISSUED: "Сертификат выпущен",
  RESOURCE_CREATED: "Ресурс создан",
  RESOURCE_UPDATED: "Ресурс изменён",
  RESOURCE_DISABLED_ACCESS_DENIED: "Отключённый ресурс заблокирован",
  LDAP_USER_CREATE_REQUESTED: "Создание пользователя запрошено",
  LDAP_USER_CREATED: "Пользователь создан",
  LDAP_USER_CREATE_FAILED: "Ошибка создания пользователя",
  LDAP_USER_DELETE_REQUESTED: "Удаление пользователя запрошено",
  LDAP_USER_DELETED: "Пользователь удалён",
  LDAP_USER_DELETE_FAILED: "Ошибка удаления пользователя",
  LDAP_USER_ACCESS_UPDATED: "Права пользователя изменены",
  LDAP_USER_RESOURCE_ACCESS_GRANTED: "Доступ к ресурсу выдан",
  LDAP_USER_RESOURCE_ACCESS_REVOKED: "Доступ к ресурсу отозван",
  LDAP_USER_SESSIONS_TERMINATED: "Сессии пользователя завершены",
  ACCESS_REQUEST_RECOVERED: "Запрос доступа восстановлен",
  CREDENTIAL_ROTATION_STARTED: "Смена учётных данных начата",
  CREDENTIAL_ROTATION_SUCCEEDED: "Учётные данные изменены",
  CREDENTIAL_ROTATION_FAILED: "Ошибка смены учётных данных",
  CREDENTIAL_ROTATION_RECOVERED: "Смена учётных данных восстановлена",
  CREDENTIAL_DEPENDENCY_UPDATED: "Зависимая настройка обновлена",
  CREDENTIAL_DEPENDENCY_UPDATE_FAILED: "Ошибка зависимой настройки",
  TARGET_RESOURCE_READ: "Данные ресурса прочитаны",
  TARGET_RESOURCE_CHANGED: "Данные ресурса изменены",
  ACCESS_APPROVAL_REQUESTED: "Согласование доступа запрошено",
  ACCESS_APPROVAL_APPROVED: "Доступ согласован",
  ACCESS_APPROVAL_REJECTED: "Доступ отклонён",
  ACCESS_APPROVAL_CONSUMED: "Согласование использовано",
  ACCESS_APPROVAL_EXPIRED: "Согласование истекло",
  JIT_ACCOUNT_CREATED: "Временная учётная запись создана",
  JIT_ACCOUNT_REVOKED: "Временная учётная запись удалена",
  MANAGED_ACCOUNT_LIFECYCLE_UPDATED: "Жизненный цикл учётной записи изменён",
  MANAGED_ACCOUNT_VERIFIED: "Учётная запись проверена",
  MANAGED_ACCOUNT_OUT_OF_SYNC: "Учётная запись рассинхронизирована",
  RESOURCE_APPROVAL_POLICY_REQUESTED: "Изменение политики запрошено",
  RESOURCE_APPROVAL_POLICY_APPROVED: "Изменение политики одобрено",
  RESOURCE_APPROVAL_POLICY_REJECTED: "Изменение политики отклонено",
  RESOURCE_APPROVAL_POLICY_CANCELLED: "Изменение политики отменено",
  TOKEN_ENROLLMENT_REQUESTED: "Регистрация токена запрошена",
  TOKEN_ENROLLMENT_APPROVED: "Регистрация токена одобрена",
  TOKEN_ENROLLMENT_REJECTED: "Регистрация токена отклонена",
  TOKEN_ENROLLMENT_TICKET_ISSUED: "Билет регистрации токена выдан",
  TOKEN_ENROLLMENT_STATION_REGISTERED: "Служба регистрации зарегистрирована",
  TOKEN_ENROLLMENT_STATION_DISABLED: "Служба регистрации отключена",
  TOKEN_ENROLLMENT_STATION_AUTHORIZED: "Служба регистрации допущена",
  TOKEN_ENROLLMENT_CSR_ACCEPTED: "Запрос сертификата токена принят",
  TOKEN_ENROLLMENT_PROOF_VERIFIED: "Владение ключом токена подтверждено",
  TOKEN_ENROLLMENT_FAILED: "Ошибка регистрации токена",
  TOKEN_ENROLLMENT_CANCELLED: "Регистрация токена отменена",
  ENROLLMENT_STATION_REQUESTED: "Регистрация службы запрошена",
  ENROLLMENT_STATION_APPROVED: "Регистрация службы одобрена",
  ENROLLMENT_STATION_REJECTED: "Регистрация службы отклонена",
  ENROLLMENT_STATION_BOOTSTRAP_ISSUED: "Разрешение службы выдано",
  ENROLLMENT_STATION_CSR_ACCEPTED: "Запрос сертификата службы принят",
  ENROLLMENT_STATION_ACTIVATED: "Служба регистрации активирована",
  ENROLLMENT_STATION_ONBOARDING_CANCELLED: "Регистрация службы отменена",
  ENROLLMENT_STATION_ONBOARDING_FAILED: "Ошибка регистрации службы",
  HARDWARE_TOKEN_FIRST_USE_ACTIVATED: "Токен активирован при первом входе",
  HARDWARE_TOKEN_CERTIFICATE_SETUP_COMPLETED: "Сертификат токена установлен",
  HARDWARE_TOKEN_SUSPENDED: "Токен приостановлен",
  HARDWARE_TOKEN_RESTORED: "Токен восстановлен",
  HARDWARE_TOKEN_UNBOUND: "Токен отвязан",
  HARDWARE_TOKEN_ACTION_REQUESTED: "Изменение токена запрошено",
  HARDWARE_TOKEN_ACTION_APPROVED: "Изменение токена одобрено",
  HARDWARE_TOKEN_ACTION_REJECTED: "Изменение токена отклонено",
  HARDWARE_TOKEN_REVOKED: "Токен отозван",
};

const AUDIT_EVENT_FILTERS = Object.entries(AUDIT_EVENT_LABELS);

export function AuditLogPanel({
  logs: auditLogs,
  visibleLogs: visibleAuditLogs,
  offset: auditOffset,
  pageSize: AUDIT_PAGE_SIZE,
  hasNextPage: hasNextAuditPage,
  error: auditError,
  actorFilter: auditActorFilter,
  setActorFilter: setAuditActorFilter,
  eventFilter: auditEventFilter,
  setEventFilter: setAuditEventFilter,
  resultFilter: auditResultFilter,
  setResultFilter: setAuditResultFilter,
  fromFilter: auditFromFilter,
  setFromFilter: setAuditFromFilter,
  toFilter: auditToFilter,
  setToFilter: setAuditToFilter,
  applyFilters: applyAuditFilters,
  refreshAudit,
}: AuditLogPanelProps) {
  return (
    <section className="audit-panel" id="audit-log">
      <div className="audit-heading">
        <div>
          {/* <p className="eyebrow">Только для администратора</p> */}
          <h2>Последние события аудита</h2>
        </div>
        <div className="audit-actions">
          <button
            className="secondary"
            type="button"
            onClick={() => void refreshAudit()}
          >
            Обновить
          </button>
        </div>
      </div>

      <form className="audit-filter-form" onSubmit={applyAuditFilters}>
        <label>
          Пользователь
          <input
            type="text"
            value={auditActorFilter}
            onChange={(event) => setAuditActorFilter(event.target.value)}
            maxLength={128}
            placeholder="ivanov"
          />
        </label>
        <label>
          Событие
          <select
            value={auditEventFilter}
            onChange={(event) => setAuditEventFilter(event.target.value)}
          >
            <option value="">Все</option>
            {AUDIT_EVENT_FILTERS.map(([code, label]) => (
              <option key={code} value={code}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label>
          Результат
          <select
            value={auditResultFilter}
            onChange={(event) => setAuditResultFilter(event.target.value)}
          >
            <option value="">Все</option>
            <option value="SUCCESS">SUCCESS</option>
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
            <option value="ERROR">ERROR</option>
          </select>
        </label>
        <label>
          От
          <input
            type="datetime-local"
            value={auditFromFilter}
            onChange={(event) => setAuditFromFilter(event.target.value)}
          />
        </label>
        <label>
          До
          <input
            type="datetime-local"
            value={auditToFilter}
            onChange={(event) => setAuditToFilter(event.target.value)}
          />
        </label>
        <button type="submit">Применить</button>
      </form>

      {auditError && <p className="audit-error">{auditError}</p>}

      <ScrollableTable
        className="audit-table-wrap"
        ariaLabel="Последние события аудита"
        resetKey={`${auditOffset}:${auditLogs.length}`}
      >
        <table>
          <thead>
            <tr>
              <th>Время</th>
              <th>Пользователь</th>
              <th>Событие</th>
              <th>Результат</th>
              <th>Объект</th>
              <th>Сессия</th>
            </tr>
          </thead>
          <tbody>
            {visibleAuditLogs.map((log) => (
              <tr key={log.id}>
                <td>{new Date(log.createdAt).toLocaleString("ru-RU")}</td>
                <td>{log.actorUsername}</td>
                <td title={log.eventType}>
                  {AUDIT_EVENT_LABELS[log.eventType] ?? log.eventType}
                </td>
                <td>
                  <span className={`result-tag result-${log.result}`}>
                    {log.result}
                  </span>
                </td>
                <td>{log.objectName ?? "—"}</td>
                <td title={log.sessionId ?? undefined}>
                  {log.sessionId ? log.sessionId.slice(0, 8) : "—"}
                </td>
              </tr>
            ))}
            {auditLogs.length === 0 && (
              <tr>
                <td colSpan={6}>Событий пока нет.</td>
              </tr>
            )}
          </tbody>
        </table>
      </ScrollableTable>
      {(auditOffset > 0 || hasNextAuditPage) && (
        <nav
          className="large-table-pagination"
          aria-label="Страницы журнала аудита"
        >
          <button
            className="secondary"
            type="button"
            disabled={auditOffset === 0}
            onClick={() =>
              void refreshAudit(Math.max(0, auditOffset - AUDIT_PAGE_SIZE))
            }
          >
            Назад
          </button>
          <div className="large-table-page-tabs">
            <button
              className="large-table-page-tab active"
              type="button"
              aria-current="page"
              aria-label={`Страница ${Math.floor(auditOffset / AUDIT_PAGE_SIZE) + 1}`}
            >
              {Math.floor(auditOffset / AUDIT_PAGE_SIZE) + 1}
            </button>
          </div>
          <button
            className="secondary"
            type="button"
            disabled={!hasNextAuditPage}
            onClick={() => void refreshAudit(auditOffset + AUDIT_PAGE_SIZE)}
          >
            Далее
          </button>
        </nav>
      )}
    </section>
  );
}
