import type { ResourcePolicyChangeSummary } from "./app-model";

interface ResourcePolicyChangesPanelProps {
  isApproverConsole: boolean;
  currentUsername: string;
  isResourceActionLoading: boolean;
  resourcePolicyChanges: ResourcePolicyChangeSummary[];
  refreshResourcePolicyChanges: () => Promise<void>;
  setResourceAdminError: (message: string) => void;
  decidePolicyChange: (
    changeId: string,
    decision: "approve" | "reject",
  ) => Promise<void>;
  cancelPolicyChange: (changeId: string) => Promise<void>;
}

export function ResourcePolicyChangesPanel({
  isApproverConsole,
  currentUsername,
  isResourceActionLoading,
  resourcePolicyChanges,
  refreshResourcePolicyChanges,
  setResourceAdminError,
  decidePolicyChange,
  cancelPolicyChange,
}: ResourcePolicyChangesPanelProps) {
  return (
    <section className="admin-panel" id="resource-policy-changes">
      <div className="audit-heading">
        <div>
          <p className="eyebrow">Разделение полномочий</p>
          <h2>Изменения политики согласования</h2>
        </div>
        <button
          type="button"
          className="secondary"
          disabled={isResourceActionLoading}
          onClick={() => {
            void refreshResourcePolicyChanges().catch(
              (requestError: unknown) => {
                setResourceAdminError(
                  requestError instanceof Error
                    ? requestError.message
                    : "Не удалось обновить заявки изменения политики.",
                );
              },
            );
          }}
        >
          Обновить
        </button>
      </div>
      <div className="audit-table-wrapper">
        <table>
          <thead>
            <tr>
              <th>Ресурс</th>
              <th>Запрошено</th>
              <th>Обоснование</th>
              <th>Статус</th>
              <th>Инициатор</th>
              <th>Действие</th>
            </tr>
          </thead>
          <tbody>
            {resourcePolicyChanges.map((change) => (
              <tr key={change.id}>
                <td>
                  <code>{change.resourceCode}</code>
                </td>
                <td>
                  {change.requestedApprovalRequired
                    ? "Включить согласование"
                    : "Отключить согласование"}
                </td>
                <td>{change.justification}</td>
                <td>{change.status}</td>
                <td>{change.requestedBy}</td>
                <td>
                  {isApproverConsole && change.status === "PENDING" ? (
                    <div className="table-action-group">
                      <button
                        type="button"
                        className="table-action"
                        disabled={isResourceActionLoading}
                        onClick={() =>
                          void decidePolicyChange(change.id, "approve")
                        }
                      >
                        Одобрить
                      </button>
                      <button
                        type="button"
                        className="secondary table-action"
                        disabled={isResourceActionLoading}
                        onClick={() =>
                          void decidePolicyChange(change.id, "reject")
                        }
                      >
                        Отклонить
                      </button>
                    </div>
                  ) : !isApproverConsole &&
                    change.status === "PENDING" &&
                    change.requestedBy === currentUsername ? (
                    <button
                      type="button"
                      className="secondary table-action"
                      disabled={isResourceActionLoading}
                      onClick={() => void cancelPolicyChange(change.id)}
                    >
                      Отменить заявку
                    </button>
                  ) : (
                    "—"
                  )}
                </td>
              </tr>
            ))}
            {resourcePolicyChanges.length === 0 && (
              <tr>
                <td colSpan={6}>Заявок изменения политики согласования нет.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
