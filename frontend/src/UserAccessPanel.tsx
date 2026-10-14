import type { FormEventHandler } from "react";

import type {
  AccessAllowedResponse,
  AccessApprovalSummary,
  ResourceSummary,
} from "./app-model";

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
  return (
    <div
      className={`content-grid ${hasRequestedAccess ? "" : "result-hidden"}`}
    >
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
              Ресурс назначен пользователю, но сейчас недоступен по сетевым или
              временным условиям. Проверьте часы, дни недели, часовой пояс и
              разрешённые IP-адреса в правах пользователя.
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
                ? "Ресурс сейчас недоступен"
                : hasOpenApprovalForSelectedResource
                  ? "Заявка уже отправлена"
                  : selectedResource?.approvalRequired
                    ? "Отправить заявку"
                    : "Получить доступ"}
          </button>
        </form>
      </section>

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
                      : pendingApproval.status === "REJECTED"
                        ? "Заявка отклонена"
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
