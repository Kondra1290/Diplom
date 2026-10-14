import { ScrollableTable, TablePagination } from "./TablePagination";
import type {
  AccessApprovalSummary,
  ApprovalFilter,
  ResourceAdministrationSummary,
  ResourcePolicyChangeSummary,
} from "./app-model";
import { APPROVAL_STATUS_LABELS } from "./app-presenters";

interface AccessApprovalsPanelProps {
  isAdminConsole: boolean;
  isApproverConsole: boolean;
  approvalFilter: ApprovalFilter;
  setApprovalFilter: (filter: ApprovalFilter) => void;
  approvalPages: {
    currentPage: number;
    pageCount: number;
    pageRows: AccessApprovalSummary[];
    setPage: (page: number) => void;
  };
  filteredAdminApprovals: AccessApprovalSummary[];
  adminResources: ResourceAdministrationSummary[];
  resourcePolicyChanges: ResourcePolicyChangeSummary[];
  isResourceActionLoading: boolean;
  refreshAdminApprovals: () => Promise<void>;
  changeResourceApproval: (
    resource: ResourceAdministrationSummary,
  ) => Promise<void>;
  decideApproval: (
    approvalId: string,
    decision: "approve" | "reject",
  ) => Promise<void>;
}

export function AccessApprovalsPanel({
  isAdminConsole,
  isApproverConsole,
  approvalFilter,
  setApprovalFilter,
  approvalPages,
  filteredAdminApprovals,
  adminResources,
  resourcePolicyChanges,
  isResourceActionLoading,
  refreshAdminApprovals,
  changeResourceApproval,
  decideApproval,
}: AccessApprovalsPanelProps) {
  const activeResources = adminResources.filter((item) => item.active);
  const pendingPolicyResources = new Set(
    resourcePolicyChanges
      .filter((change) => change.status === "PENDING")
      .map((change) => change.resourceCode),
  );

  return (
    <section className="admin-panel" id="access-approvals">
      <div className="audit-heading">
        <div>
          <p className="eyebrow">Контроль доступа</p>
          <h2>Заявки на согласование</h2>
          <p className="section-explanation">
            Заявку создаёт сотрудник при запросе ресурса с обязательным
            согласованием. После одобрения сотрудник должен активировать
            разрешение до указанного срока. Статусы обновляются автоматически.
          </p>
        </div>
        <div className="approval-toolbar">
          <label>
            Показать
            <select
              value={approvalFilter}
              onChange={(event) =>
                setApprovalFilter(event.target.value as ApprovalFilter)
              }
            >
              <option value="ALL">Все заявки</option>
              <option value="ACTIVE">Требуют внимания</option>
              <option value="COMPLETED">Завершённые</option>
            </select>
          </label>
          <button
            type="button"
            className="secondary"
            disabled={isResourceActionLoading}
            onClick={() => void refreshAdminApprovals()}
          >
            Обновить
          </button>
        </div>
      </div>

      {isAdminConsole && (
        <div className="approval-resource-settings">
          <div>
            <strong>Ресурсы с обязательным согласованием</strong>
            <p>
              Нажмите на ресурс, чтобы включить или выключить создание заявок
              для него. Для защищённой политики будет создана отдельная заявка.
            </p>
          </div>
          <div className="approval-resource-list">
            {activeResources.map((item) => {
              const hasPendingPolicyChange = pendingPolicyResources.has(
                item.code,
              );
              return (
                <button
                  type="button"
                  className={
                    item.approvalRequired
                      ? "approval-resource-enabled"
                      : "secondary"
                  }
                  aria-pressed={item.approvalRequired}
                  disabled={isResourceActionLoading}
                  key={item.code}
                  onClick={() => void changeResourceApproval(item)}
                >
                  {item.name}: {item.approvalRequired ? "включено" : "выключено"}
                  {hasPendingPolicyChange ? " · ожидает согласования" : ""}
                </button>
              );
            })}
            {activeResources.length === 0 && (
              <span>Активных ресурсов нет.</span>
            )}
          </div>
        </div>
      )}

      <ScrollableTable
        className="audit-table-wrap"
        ariaLabel="Заявки на согласование доступа"
        resetKey={`${approvalPages.currentPage}:${filteredAdminApprovals.length}`}
      >
        <table>
          <thead>
            <tr>
              <th>Создана</th>
              <th>Пользователь</th>
              <th>Ресурс</th>
              <th>Обоснование</th>
              <th>Статус</th>
              <th>Решение</th>
              <th>Действие</th>
            </tr>
          </thead>
          <tbody>
            {approvalPages.pageRows.map((approval) => (
              <tr key={approval.id}>
                <td>
                  {new Date(approval.requestedAt).toLocaleString("ru-RU")}
                </td>
                <td>{approval.requesterUsername}</td>
                <td>
                  <code>{approval.resourceCode}</code>
                </td>
                <td>{approval.justification}</td>
                <td>
                  <span
                    className={`approval-status approval-status-${approval.status.toLowerCase()}`}
                  >
                    {APPROVAL_STATUS_LABELS[approval.status]}
                  </span>
                  {approval.status === "APPROVED" && (
                    <small>
                      до {new Date(approval.expiresAt).toLocaleString("ru-RU")}
                    </small>
                  )}
                </td>
                <td>
                  {approval.decidedBy ? (
                    <>
                      {approval.decidedBy}
                      <small>
                        {approval.decidedAt
                          ? new Date(approval.decidedAt).toLocaleString("ru-RU")
                          : ""}
                      </small>
                    </>
                  ) : (
                    "—"
                  )}
                </td>
                <td>
                  {isApproverConsole && approval.status === "PENDING" && (
                    <div className="table-action-group">
                      <button
                        type="button"
                        className="table-action"
                        disabled={isResourceActionLoading}
                        onClick={() =>
                          void decideApproval(approval.id, "approve")
                        }
                      >
                        Одобрить
                      </button>
                      <button
                        type="button"
                        className="secondary table-action"
                        disabled={isResourceActionLoading}
                        onClick={() =>
                          void decideApproval(approval.id, "reject")
                        }
                      >
                        Отклонить
                      </button>
                    </div>
                  )}
                  {isApproverConsole && approval.status === "APPROVED" && (
                    <button
                      type="button"
                      className="secondary table-action"
                      disabled={isResourceActionLoading}
                      onClick={() => void decideApproval(approval.id, "reject")}
                    >
                      Отозвать разрешение
                    </button>
                  )}
                  {(!isApproverConsole ||
                    ["REJECTED", "CONSUMED", "EXPIRED"].includes(
                      approval.status,
                    )) && "—"}
                </td>
              </tr>
            ))}
            {filteredAdminApprovals.length === 0 && (
              <tr>
                <td colSpan={7}>Заявок в выбранной категории нет.</td>
              </tr>
            )}
          </tbody>
        </table>
      </ScrollableTable>
      <TablePagination
        ariaLabel="Страницы заявок на согласование"
        currentPage={approvalPages.currentPage}
        pageCount={approvalPages.pageCount}
        onPageChange={approvalPages.setPage}
      />
    </section>
  );
}
