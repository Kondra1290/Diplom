import { type FormEvent, useCallback, useState } from "react";

import { requestJson } from "./api";
import { ScrollableTable, TablePagination } from "./TablePagination";
import { usePaginatedRows } from "./useTablePagination";
import { useVisibilityPolling } from "./useVisibilityPolling";

interface SoftwareCertificateApproval {
  id: string;
  username: string;
  trustedDeviceName: string;
  trustedDevicePlatform: "WINDOWS" | "LINUX";
  status:
    | "PENDING_APPROVAL"
    | "APPROVED"
    | "REJECTED"
    | "CANCELLED"
    | "READY"
    | "CLAIMED"
    | "CERTIFICATE_ISSUED"
    | "COMPLETED"
    | "FAILED"
    | "EXPIRED";
  requestedBy: string;
  requestedAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
}

interface ClientCertificateActionRequest {
  id: string;
  certificateSerial: string;
  ownerUsername: string;
  action: "SUSPEND" | "RESTORE" | "REVOKE";
  status: "PENDING" | "APPROVED" | "REJECTED" | "CANCELLED";
  requestedBy: string;
  requestedAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
}

type PendingCertificateDecision =
  | {
      kind: "enrollment";
      item: SoftwareCertificateApproval;
      decision: "approve" | "reject";
    }
  | {
      kind: "action";
      item: ClientCertificateActionRequest;
      decision: "approve" | "reject";
    };

const STATUS_LABELS: Record<SoftwareCertificateApproval["status"], string> = {
  PENDING_APPROVAL: "Ожидает согласования",
  APPROVED: "Согласована",
  REJECTED: "Отклонена",
  CANCELLED: "Отменена",
  READY: "Установщик выдан",
  CLAIMED: "Установка начата",
  CERTIFICATE_ISSUED: "Сертификат выпущен",
  COMPLETED: "Установлен",
  FAILED: "Ошибка",
  EXPIRED: "Истекла",
};

export function SoftwareCertificateApprovalsPanel({
  apiUrl,
}: {
  apiUrl: string;
}) {
  const [items, setItems] = useState<SoftwareCertificateApproval[]>([]);
  const [actions, setActions] = useState<ClientCertificateActionRequest[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string>();
  const [message, setMessage] = useState<string>();
  const [pendingDecision, setPendingDecision] =
    useState<PendingCertificateDecision>();
  const [decisionComment, setDecisionComment] = useState("");
  const pages = usePaginatedRows(items);
  const actionPages = usePaginatedRows(actions);

  const refresh = useCallback(
    async (quiet = false) => {
      try {
        const [result, actionResult] = await Promise.all([
          requestJson<SoftwareCertificateApproval[]>(
            apiUrl,
            "/approver/software-certificate-enrollments",
          ),
          requestJson<ClientCertificateActionRequest[]>(
            apiUrl,
            "/approver/demo-client-certificates/action-requests",
          ),
        ]);
        setItems(result);
        setActions(actionResult);
        if (!quiet) setError(undefined);
      } catch (caught) {
        if (!quiet) {
          setError(
            caught instanceof Error
              ? caught.message
              : "Не удалось загрузить заявки на программные сертификаты",
          );
        }
      }
    },
    [apiUrl],
  );

  useVisibilityPolling(() => refresh(true), 5_000, true, true);

  async function decide(
    item: SoftwareCertificateApproval,
    decision: "approve" | "reject",
    comment: string,
  ) {
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      await requestJson(
        apiUrl,
        `/approver/software-certificate-enrollments/${encodeURIComponent(item.id)}/${decision}`,
        {
          method: "POST",
          body: JSON.stringify({ comment: comment || undefined }),
        },
      );
      setMessage(
        decision === "approve"
          ? "Выпуск программного сертификата согласован"
          : "Заявка отклонена",
      );
      await refresh(true);
      setPendingDecision(undefined);
      setDecisionComment("");
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "Решение не сохранено",
      );
    } finally {
      setLoading(false);
    }
  }

  async function decideAction(
    item: ClientCertificateActionRequest,
    decision: "approve" | "reject",
    comment: string,
  ) {
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      await requestJson(
        apiUrl,
        `/approver/demo-client-certificates/action-requests/${encodeURIComponent(item.id)}/${decision}`,
        {
          method: "POST",
          body: JSON.stringify({ comment: comment || undefined }),
        },
      );
      setMessage(
        decision === "approve"
          ? "Изменение сертификата согласовано и выполнено"
          : "Заявка изменения сертификата отклонена",
      );
      await refresh(true);
      setPendingDecision(undefined);
      setDecisionComment("");
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "Решение не сохранено",
      );
    } finally {
      setLoading(false);
    }
  }

  function openDecision(selection: PendingCertificateDecision): void {
    setError(undefined);
    setMessage(undefined);
    setDecisionComment("");
    setPendingDecision(selection);
  }

  function closeDecision(): void {
    if (loading) return;
    setPendingDecision(undefined);
    setDecisionComment("");
    setError(undefined);
  }

  function submitDecision(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    if (!pendingDecision) return;

    const comment = decisionComment.trim();
    if (pendingDecision.decision === "reject" && !comment) {
      setError("Укажите причину отклонения заявки");
      return;
    }

    if (pendingDecision.kind === "enrollment") {
      void decide(pendingDecision.item, pendingDecision.decision, comment);
    } else {
      void decideAction(
        pendingDecision.item,
        pendingDecision.decision,
        comment,
      );
    }
  }

  return (
    <section className="admin-panel" id="software-certificate-approvals">
      <div className="audit-heading">
        <div>
          <h2>Программные сертификаты</h2>
        </div>
        <button
          type="button"
          className="secondary"
          disabled={loading}
          onClick={() => void refresh(false)}
        >
          Обновить
        </button>
      </div>

      {error && <p className="certificate-feedback error-text">{error}</p>}
      {message && (
        <p className="certificate-feedback success-text">{message}</p>
      )}

      <ScrollableTable
        ariaLabel="Заявки на выпуск программных сертификатов"
        resetKey={`${pages.currentPage}:${items.length}`}
      >
        <table>
          <thead>
            <tr>
              <th>Пользователь</th>
              <th>Рабочее место</th>
              <th>Инициатор</th>
              <th>Состояние</th>
              <th>Решение</th>
            </tr>
          </thead>
          <tbody>
            {pages.pageRows.map((item) => (
              <tr key={item.id}>
                <td>
                  <code>{item.username}</code>
                </td>
                <td>
                  {item.trustedDeviceName}
                  <small>{item.trustedDevicePlatform}</small>
                </td>
                <td>
                  <code>{item.requestedBy}</code>
                  <small>{new Date(item.requestedAt).toLocaleString("ru-RU")}</small>
                </td>
                <td>
                  <span
                    className={`approval-status approval-status-${item.status.toLowerCase()}`}
                  >
                    {STATUS_LABELS[item.status]}
                  </span>
                  {item.decisionComment && (
                    <small>{item.decisionComment}</small>
                  )}
                </td>
                <td>
                  {item.status === "PENDING_APPROVAL" ? (
                    <div className="table-action-group">
                      <button
                        type="button"
                        disabled={loading}
                        onClick={() =>
                          openDecision({
                            kind: "enrollment",
                            item,
                            decision: "approve",
                          })
                        }
                      >
                        Согласовать
                      </button>
                      <button
                        type="button"
                        className="danger"
                        disabled={loading}
                        onClick={() =>
                          openDecision({
                            kind: "enrollment",
                            item,
                            decision: "reject",
                          })
                        }
                      >
                        Отклонить
                      </button>
                    </div>
                  ) : item.decidedBy ? (
                    <>
                      <code>{item.decidedBy}</code>
                      <small>
                        {item.decidedAt
                          ? new Date(item.decidedAt).toLocaleString("ru-RU")
                          : ""}
                      </small>
                    </>
                  ) : (
                    "—"
                  )}
                </td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={5}>Заявки ещё не создавались.</td>
              </tr>
            )}
          </tbody>
        </table>
      </ScrollableTable>
      <TablePagination
        ariaLabel="Страницы заявок на программные сертификаты"
        currentPage={pages.currentPage}
        pageCount={pages.pageCount}
        onPageChange={pages.setPage}
      />

      <h3>Изменение состояния действующих сертификатов</h3>
      <ScrollableTable
        ariaLabel="Заявки на изменение программных сертификатов"
        resetKey={`${actionPages.currentPage}:${actions.length}`}
      >
        <table>
          <thead>
            <tr>
              <th>Пользователь</th>
              <th>Действие</th>
              <th>Инициатор</th>
              <th>Состояние</th>
              <th>Решение</th>
            </tr>
          </thead>
          <tbody>
            {actionPages.pageRows.map((item) => (
              <tr key={item.id}>
                <td>
                  <code>{item.ownerUsername}</code>
                  <small>{item.certificateSerial}</small>
                </td>
                <td>
                  {item.action === "SUSPEND"
                    ? "Приостановление"
                    : item.action === "RESTORE"
                      ? "Восстановление"
                      : "Отзыв"}
                </td>
                <td>
                  <code>{item.requestedBy}</code>
                  <small>{new Date(item.requestedAt).toLocaleString("ru-RU")}</small>
                </td>
                <td>{item.status}</td>
                <td>
                  {item.status === "PENDING" ? (
                    <div className="table-action-group">
                      <button
                        type="button"
                        disabled={loading}
                        onClick={() =>
                          openDecision({
                            kind: "action",
                            item,
                            decision: "approve",
                          })
                        }
                      >
                        Согласовать
                      </button>
                      <button
                        type="button"
                        className="danger"
                        disabled={loading}
                        onClick={() =>
                          openDecision({
                            kind: "action",
                            item,
                            decision: "reject",
                          })
                        }
                      >
                        Отклонить
                      </button>
                    </div>
                  ) : item.decidedBy ? (
                    <>
                      <code>{item.decidedBy}</code>
                      <small>
                        {item.decidedAt
                          ? new Date(item.decidedAt).toLocaleString("ru-RU")
                          : ""}
                      </small>
                      {item.decisionComment && <small>{item.decisionComment}</small>}
                    </>
                  ) : (
                    "—"
                  )}
                </td>
              </tr>
            ))}
            {actions.length === 0 && (
              <tr><td colSpan={5}>Заявки ещё не создавались.</td></tr>
            )}
          </tbody>
        </table>
      </ScrollableTable>
      <TablePagination
        ariaLabel="Страницы заявок на изменение сертификатов"
        currentPage={actionPages.currentPage}
        pageCount={actionPages.pageCount}
        onPageChange={actionPages.setPage}
      />

      {pendingDecision && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) closeDecision();
          }}
        >
          <section
            className="access-details-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="certificate-decision-title"
          >
            <div className="access-details-heading">
              <div>
                <h2 id="certificate-decision-title">
                  {pendingDecision.decision === "approve"
                    ? "Согласовать решение"
                    : "Отклонить заявку"}
                </h2>
              </div>
            </div>

            <form className="user-modal-form" onSubmit={submitDecision}>
              <p className="certificate-decision-target">
                {pendingDecision.kind === "action"
                  ? `Изменение состояния сертификата пользователя ${pendingDecision.item.ownerUsername}`
                  : `Выпуск программного сертификата пользователю ${pendingDecision.item.username}`}
              </p>
              <label>
                {pendingDecision.decision === "reject"
                  ? "Причина отклонения"
                  : "Комментарий согласующего (необязательно)"}
                <textarea
                  className="certificate-decision-comment"
                  autoFocus
                  value={decisionComment}
                  onChange={(event) => setDecisionComment(event.target.value)}
                  maxLength={1000}
                  required={pendingDecision.decision === "reject"}
                  disabled={loading}
                />
              </label>

              {error && (
                <p className="user-modal-feedback error-text" role="alert">
                  {error}
                </p>
              )}

              <div className="resource-modal-actions">
                <button
                  className="secondary"
                  type="button"
                  disabled={loading}
                  onClick={closeDecision}
                >
                  Отмена
                </button>
                <button
                  className={
                    pendingDecision.decision === "reject" ? "danger" : ""
                  }
                  type="submit"
                  disabled={loading}
                >
                  {loading
                    ? "Сохранение…"
                    : pendingDecision.decision === "approve"
                      ? "Согласовать"
                      : "Отклонить"}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}
    </section>
  );
}
