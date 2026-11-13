import type { FormEventHandler } from "react";

import type {
  AccessAllowedResponse,
  AccessApprovalSummary,
  OperationalHealthStatus,
  ResourceSummary,
} from "./app-model";
import { ScrollableTable, TablePagination } from "./TablePagination";
import { usePaginatedRows } from "./useTablePagination";

interface UserAccessPanelProps {
  hasRequestedAccess: boolean;
  catalogError?: string;
  requestAccess: FormEventHandler<HTMLFormElement>;
  resource: string;
  changeResource: (resourceCode: string) => void;
  isCatalogLoading: boolean;
  resources: ResourceSummary[];
  selectedResource?: ResourceSummary;
  accessJustification: string;
  setAccessJustification: (value: string) => void;
  hasOpenApprovalForSelectedResource: boolean;
  isLoading: boolean;
  result: AccessAllowedResponse | null;
  error?: string;
  sessionNotice?: string;
  sessionActionError?: string;
  sessionSecondsRemaining: number;
  openResource: () => void;
  closeSession: () => Promise<void>;
  pendingApproval: AccessApprovalSummary | null;
  performAccessRequest: (approvalId?: string) => Promise<void>;
  refreshPendingApproval: () => Promise<void>;
  correlationId?: string;
}

const RESOURCE_STATUS_LABELS: Record<OperationalHealthStatus, string> = {
  UNKNOWN: "Ещё не проверен",
  HEALTHY: "Доступен",
  DEGRADED: "Нестабилен",
  UNREACHABLE: "Нет соединения",
  TIMEOUT: "Тайм-аут",
  TLS_FAILED: "Ошибка TLS",
  AUTH_FAILED: "Отказ аутентификации",
  CONFIGURATION_ERROR: "Ошибка конфигурации",
  DISABLED: "Отключён",
};

function resourceStatusClass(status: OperationalHealthStatus): string {
  return status === "HEALTHY"
    ? "diagnostic-status-ok"
    : ["UNKNOWN", "DISABLED"].includes(status)
      ? "diagnostic-status-unknown"
      : "diagnostic-status-failed";
}

function formatResourceStatusDate(value?: string | null): string {
  return value ? new Date(value).toLocaleString("ru-RU") : "—";
}

export function UserAccessPanel({
  hasRequestedAccess,
  catalogError,
  requestAccess,
  resource,
  changeResource,
  isCatalogLoading,
  resources,
  selectedResource,
  accessJustification,
  setAccessJustification,
  hasOpenApprovalForSelectedResource,
  isLoading,
  result,
  error,
  sessionNotice,
  sessionActionError,
  sessionSecondsRemaining,
  openResource,
  closeSession,
  pendingApproval,
  performAccessRequest,
  refreshPendingApproval,
  correlationId,
}: UserAccessPanelProps) {
  const resourceStatusPages = usePaginatedRows(resources);

  return (
    <div
      className={`content-grid ${hasRequestedAccess ? "" : "result-hidden"}`}
    >
      <div className="user-access-primary-column">
        <section className="panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Новый запрос</p>
              <h2>Выберите ресурс</h2>
            </div>
            <span className="step">01</span>
          </div>

          {catalogError && (
            <div className="message error-message">
              <strong>Каталог недоступен</strong>
              <p>{catalogError}</p>
            </div>
          )}

          <form onSubmit={requestAccess}>
          <label>
            Ресурс
            <select
              value={resource}
              onChange={(event) => changeResource(event.target.value)}
              required
              disabled={isCatalogLoading || resources.length === 0}
            >
              {resources.length === 0 && (
                <option value="">
                  {isCatalogLoading
                    ? "Загрузка каталога…"
                    : "Нет доступных ресурсов"}
                </option>
              )}
              {resources.map((item) => (
                <option key={item.code} value={item.code}>
                  {item.name}
                  {item.approvalRequired ? " — по заявке" : ""}
                </option>
              ))}
            </select>
          </label>

          {selectedResource?.availableNow === false && (
            <p className="resource-availability-notice" role="status">
              Доступ сейчас запрещён политикой. Проверьте часы, дни недели,
              часовой пояс и разрешённые IP-адреса. Это не означает техническую
              недоступность ресурса.
            </p>
          )}

          {selectedResource?.approvalRequired && (
            <div className="approval-request-box">
              <div>
                <strong>Для ресурса требуется согласование</strong>
              </div>
              <label>
                Обоснование заявки
                <textarea
                  value={accessJustification}
                  onChange={(event) =>
                    setAccessJustification(event.target.value)
                  }
                  maxLength={1000}
                  placeholder="Например: диагностика отчётов по рабочей задаче № 125"
                  required
                  disabled={hasOpenApprovalForSelectedResource}
                />
              </label>
            </div>
          )}

          <button
            type="submit"
            disabled={
              isLoading ||
              isCatalogLoading ||
              !resource ||
              selectedResource?.availableNow === false ||
              hasOpenApprovalForSelectedResource
            }
          >
            {isLoading
              ? "Обрабатываем запрос…"
              : selectedResource?.availableNow === false
                ? "Доступ запрещён политикой"
                : hasOpenApprovalForSelectedResource
                  ? "Заявка уже отправлена"
                  : selectedResource?.approvalRequired
                    ? "Отправить заявку"
                    : "Получить доступ"}
          </button>
          </form>
        </section>

        <section className="panel user-resource-status-panel">
          <div className="user-resource-status-heading">
            <h3>Статусы доступных ресурсов</h3>
            <p>
              Статус доступа по правилам и результат последней технической
              проверки. Данные обновляются автоматически.
            </p>
          </div>
          <ScrollableTable
            className="audit-table-wrap diagnostics-table-wrap user-resource-status-table"
            ariaLabel="Статусы доступных пользователю ресурсов"
            resetKey={`${resourceStatusPages.currentPage}:${resources.length}:${resources.map((item) => `${item.code}-${item.operationalStatus}-${item.availableNow}`).join("|")}`}
          >
          <table>
            <thead>
              <tr>
                <th>Ресурс</th>
                <th>Доступ по правилам</th>
                <th>Техническое состояние</th>
                <th>Проверен</th>
              </tr>
            </thead>
            <tbody>
              {resourceStatusPages.pageRows.map((item) => {
                const operationalStatus = item.operationalStatus ?? "UNKNOWN";
                return (
                  <tr key={item.code}>
                    <td>
                      <strong>{item.name}</strong>
                      <small>{item.code}</small>
                    </td>
                    <td>
                      <span
                        className={`diagnostic-status ${
                          item.availableNow === false
                            ? "diagnostic-status-unknown"
                            : "diagnostic-status-ok"
                        }`}
                      >
                        {item.availableNow === false
                          ? "Вне условий доступа"
                          : "Разрешён"}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`diagnostic-status ${resourceStatusClass(operationalStatus)}`}
                      >
                        {RESOURCE_STATUS_LABELS[operationalStatus]}
                      </span>
                      <small>
                        {item.operationalMessage ??
                          "Техническая проверка ещё не выполнялась"}
                      </small>
                    </td>
                    <td>
                      {formatResourceStatusDate(item.operationalCheckedAt)}
                    </td>
                  </tr>
                );
              })}
              {resources.length === 0 && (
                <tr>
                  <td colSpan={4}>
                    {isCatalogLoading
                      ? "Статусы загружаются…"
                      : "Доступных ресурсов нет."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы статусов доступных ресурсов"
            currentPage={resourceStatusPages.currentPage}
            pageCount={resourceStatusPages.pageCount}
            onPageChange={resourceStatusPages.setPage}
          />
        </section>
      </div>

      {hasRequestedAccess && (
        <section className="panel result-panel" aria-live="polite">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Результат</p>
              <h2>Решение системы</h2>
            </div>
            <span className="step">02</span>
          </div>

          {isLoading && !result && !error && !sessionNotice && (
            <div className="empty-state">
              <p>Обработка запроса…</p>
            </div>
          )}

          {!result && !error && sessionNotice && (
            <div className="message success-message">
              <strong>Сессия завершена</strong>
              <p>{sessionNotice}</p>
            </div>
          )}

          {error && (
            <div className="message error-message">
              <strong>Доступ не получен</strong>
              <p>{error}</p>
            </div>
          )}

          {result && (
            <div className="session-card">
              <div className="message success-message">
                <strong>Сессия доступа готова</strong>
                <p>
                  {result.session.expiresAt === null
                    ? "Сессия действует без ограничения времени."
                    : `До завершения сессии: ${sessionSecondsRemaining} сек.`}
                </p>
              </div>
              {sessionActionError && (
                <div className="message error-message">
                  <strong>Не удалось завершить сессию</strong>
                  <p>{sessionActionError}</p>
                </div>
              )}
              <div className="session-actions">
                <button type="button" onClick={openResource}>
                  Открыть ресурс
                </button>
                <button
                  className="secondary"
                  type="button"
                  onClick={() => void closeSession()}
                >
                  Завершить сессию
                </button>
              </div>
            </div>
          )}

          {pendingApproval && !result && (
            <div className="session-card">
              <div
                className={`message ${pendingApproval.status === "REJECTED" || pendingApproval.status === "EXPIRED" ? "error-message" : "success-message"}`}
              >
                <strong>
                  {pendingApproval.status === "PENDING"
                    ? "Заявка ожидает согласования"
                    : pendingApproval.status === "APPROVED"
                      ? "Заявка одобрена"
                      : pendingApproval.status === "RESERVED"
                        ? "Создаётся сессия доступа"
                        : pendingApproval.status === "REJECTED"
                          ? "Заявка отклонена"
                          : pendingApproval.status === "CONSUMED"
                            ? "Разрешение использовано"
                            : "Срок согласования истёк"}
                </strong>
                <p>{pendingApproval.justification}</p>
                {pendingApproval.status === "APPROVED" && (
                  <p>
                    Разрешение выдано. Для создания сессии нажмите «Получить
                    доступ» до окончания срока согласования.
                  </p>
                )}
              </div>
              <div className="session-actions">
                {pendingApproval.status === "APPROVED" ? (
                  <button
                    type="button"
                    onClick={() =>
                      void performAccessRequest(pendingApproval.id)
                    }
                  >
                    Получить доступ
                  </button>
                ) : pendingApproval.status === "PENDING" ? (
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => void refreshPendingApproval()}
                  >
                    Проверить решение
                  </button>
                ) : null}
              </div>
            </div>
          )}

          {correlationId && (
            <p className="correlation">
              Correlation ID <code>{correlationId}</code>
            </p>
          )}
        </section>
      )}
    </div>
  );
}
