import { ScrollableTable, TablePagination } from "./TablePagination";
import type {
  ConnectorProfileSummary,
  CredentialRotationSummary,
  ResourceAdministrationSummary,
} from "./app-model";
import {
  credentialRotationStatusLabel,
  sessionTtlLabel,
} from "./app-presenters";

interface ResourceCatalogPanelProps {
  resources: ResourceAdministrationSummary[];
  connectorProfiles: ConnectorProfileSummary[];
  rotations: CredentialRotationSummary[];
  pages: {
    currentPage: number;
    pageCount: number;
    pageRows: ResourceAdministrationSummary[];
    setPage: (page: number) => void;
  };
  isLoading: boolean;
  rotatingResourceCode?: string;
  error?: string;
  message?: string;
  openResourceModal: () => void;
  openEditResourceModal: (resource: ResourceAdministrationSummary) => void;
  refreshResources: () => void;
  requestApprovalPolicyChange: (
    resource: ResourceAdministrationSummary,
  ) => void;
  setResourcePamMode: (
    resource: ResourceAdministrationSummary,
    patch: { approvalRequired: boolean },
  ) => Promise<unknown>;
  setResourceActive: (resourceCode: string, active: boolean) => Promise<void>;
  rotateResourceCredential: (resourceCode: string) => Promise<void>;
  retryRotationRecovery: (rotation: CredentialRotationSummary) => Promise<void>;
}

export function ResourceCatalogPanel({
  resources: adminResources,
  connectorProfiles,
  rotations: credentialRotations,
  pages: resourcePages,
  isLoading: isResourceActionLoading,
  rotatingResourceCode,
  error: resourceAdminError,
  message: resourceAdminMessage,
  openResourceModal,
  openEditResourceModal,
  refreshResources: refreshAdminResources,
  requestApprovalPolicyChange,
  setResourcePamMode,
  setResourceActive,
  rotateResourceCredential,
  retryRotationRecovery,
}: ResourceCatalogPanelProps) {
  return (
    <section className="admin-panel" id="resource-catalog">
      <div className="audit-heading">
        <div>
          <h2>Каталог ресурсов</h2>
        </div>
        <div className="catalog-heading-actions">
          <button
            type="button"
            onClick={openResourceModal}
            disabled={isResourceActionLoading}
          >
            Добавить ресурс
          </button>
          <button
            className="secondary"
            type="button"
            onClick={refreshAdminResources}
            disabled={isResourceActionLoading}
          >
            Обновить
          </button>
        </div>
      </div>

      {resourceAdminError && (
        <p className="certificate-feedback error-text">{resourceAdminError}</p>
      )}
      {resourceAdminMessage && (
        <p className="certificate-feedback success-text">
          {resourceAdminMessage}
        </p>
      )}

      <ScrollableTable
        className="audit-table-wrap"
        ariaLabel="Каталог ресурсов"
        resetKey={`${resourcePages.currentPage}:${adminResources.length}`}
      >
        <table>
          <thead>
            <tr>
              <th>Код</th>
              <th>Название</th>
              <th>Учётные данные</th>
              <th>Профиль</th>
              <th>Целевой URL</th>
              <th>TTL сессии</th>
              <th>Статус</th>
              <th>Режим доступа</th>
              <th>Ротация</th>
              <th>Действие</th>
            </tr>
          </thead>
          <tbody>
            {resourcePages.pageRows.map((item) => {
              const rotation = credentialRotations.find(
                (entry) => entry.resourceCode === item.code,
              );

              return (
                <tr key={item.code}>
                  <td>
                    <code className="serial-number">{item.code}</code>
                  </td>
                  <td>
                    <span>{item.name}</span>
                  </td>
                  <td>
                    {item.code === "postgres-demo"
                      ? "Персональные учётные записи пользователей"
                      : item.credentialReference.label}
                  </td>
                  <td>
                    {connectorProfiles.find(
                      (profile) => profile.code === item.connectorProfileCode,
                    )?.label ?? item.connectorProfileCode}
                  </td>
                  <td>
                    <code className="serial-number">
                      {item.targetUrl ?? "не настроен"}
                    </code>
                  </td>
                  <td>{sessionTtlLabel(item.sessionTtlSeconds)}</td>
                  <td>
                    <span
                      className={`result-tag ${
                        item.active ? "result-SUCCESS" : "result-DENY"
                      }`}
                    >
                      {item.active ? "ACTIVE" : "DISABLED"}
                    </span>
                  </td>
                  <td>
                    <div className="table-action-group">
                      <button
                        className="secondary table-action"
                        type="button"
                        disabled={isResourceActionLoading}
                        onClick={() => openEditResourceModal(item)}
                      >
                        Изменить
                      </button>
                      <button
                        className="secondary table-action"
                        type="button"
                        disabled={
                          isResourceActionLoading || item.criticalResource
                        }
                        onClick={() =>
                          void (item.approvalPolicyLocked
                            ? requestApprovalPolicyChange(item)
                            : setResourcePamMode(item, {
                                approvalRequired: !item.approvalRequired,
                              }))
                        }
                      >
                        {item.approvalRequired
                          ? `Согласование: включено${item.criticalResource ? " (обязательно)" : item.approvalPolicyLocked ? " (защищено)" : ""}`
                          : `Согласование: выключено${item.approvalPolicyLocked ? " (защищено)" : ""}`}
                      </button>
                    </div>
                  </td>
                  <td>
                    <span
                      className={`result-tag ${
                        rotation?.status === "SUCCEEDED"
                          ? "result-SUCCESS"
                          : rotation?.status === "FAILED" ||
                              rotation?.status === "RECOVERY_REQUIRED" ||
                              rotation?.status === "MANUAL_RECOVERY_REQUIRED"
                            ? "result-DENY"
                            : ""
                      }`}
                    >
                      {credentialRotationStatusLabel(rotation?.status)}
                    </span>
                  </td>
                  <td>
                    <div className="table-action-group">
                      <button
                        className="secondary table-action"
                        type="button"
                        disabled={
                          isResourceActionLoading ||
                          Boolean(rotatingResourceCode)
                        }
                        onClick={() =>
                          void setResourceActive(item.code, !item.active)
                        }
                      >
                        {item.active ? "Отключить" : "Включить"}
                      </button>
                      <button
                        data-testid={`rotate-${item.code}`}
                        className="secondary table-action"
                        type="button"
                        disabled={
                          Boolean(rotatingResourceCode) ||
                          !rotation?.supported ||
                          !rotation?.configured ||
                          rotation?.status === "RUNNING" ||
                          rotation?.status === "RECOVERY_REQUIRED" ||
                          rotation?.status === "MANUAL_RECOVERY_REQUIRED"
                        }
                        onClick={() => void rotateResourceCredential(item.code)}
                        title={
                          rotation?.supported && !rotation.automatic
                            ? "Только ручная ротация с подтверждением"
                            : rotation?.automatic
                              ? "Поддерживается ручная и автоматическая ротация"
                              : "Ротация не поддерживается"
                        }
                      >
                        {rotatingResourceCode === item.code
                          ? "Ротация…"
                          : "Сменить пароль"}
                      </button>
                      {(rotation?.status === "RECOVERY_REQUIRED" ||
                        rotation?.status === "MANUAL_RECOVERY_REQUIRED") && (
                        <button
                          data-testid={`recover-${item.code}`}
                          className="secondary table-action"
                          type="button"
                          disabled={Boolean(rotatingResourceCode)}
                          onClick={() => void retryRotationRecovery(rotation)}
                        >
                          {rotatingResourceCode === item.code
                            ? "Восстановление…"
                            : "Повторить восстановление"}
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
            {adminResources.length === 0 && (
              <tr>
                <td colSpan={10}>Каталог ресурсов пуст.</td>
              </tr>
            )}
          </tbody>
        </table>
      </ScrollableTable>
      <TablePagination
        ariaLabel="Страницы каталога ресурсов"
        currentPage={resourcePages.currentPage}
        pageCount={resourcePages.pageCount}
        onPageChange={resourcePages.setPage}
      />
    </section>
  );
}
