import { useCallback, useState } from "react";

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
  ) {
    const comment =
      decision === "reject"
        ? window.prompt("Укажите причину отклонения заявки")
        : window.prompt("Комментарий согласующего (необязательно)", "");
    if (comment === null || (decision === "reject" && !comment.trim())) return;
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      await requestJson(
        apiUrl,
        `/approver/software-certificate-enrollments/${encodeURIComponent(item.id)}/${decision}`,
        {
          method: "POST",
          body: JSON.stringify({ comment: comment.trim() || undefined }),
        },
      );
      setMessage(
        decision === "approve"
          ? "Выпуск программного сертификата согласован"
          : "Заявка отклонена",
      );
      await refresh(true);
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
  ) {
    const comment =
      decision === "reject"
        ? window.prompt("Укажите причину отклонения заявки")
        : window.prompt("Комментарий согласующего (необязательно)", "");
    if (comment === null || (decision === "reject" && !comment.trim())) return;
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      await requestJson(
        apiUrl,
        `/approver/demo-client-certificates/action-requests/${encodeURIComponent(item.id)}/${decision}`,
        {
          method: "POST",
          body: JSON.stringify({ comment: comment.trim() || undefined }),
        },
      );
      setMessage(
        decision === "approve"
          ? "Изменение сертификата согласовано и выполнено"
          : "Заявка изменения сертификата отклонена",
      );
      await refresh(true);
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "Решение не сохранено",
      );
    } finally {
      setLoading(false);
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
                        onClick={() => void decide(item, "approve")}
                      >
                        Согласовать
                      </button>
                      <button
                        type="button"
                        className="danger"
                        disabled={loading}
                        onClick={() => void decide(item, "reject")}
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
                        onClick={() => void decideAction(item, "approve")}
                      >
                        Согласовать
                      </button>
                      <button
                        type="button"
                        className="danger"
                        disabled={loading}
                        onClick={() => void decideAction(item, "reject")}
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
    </section>
  );
}
