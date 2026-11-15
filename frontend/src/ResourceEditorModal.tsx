import type { FormEventHandler } from "react";

import { ScrollableSelect } from "./ScrollableSelect";
import { SESSION_TTL_UNITS } from "./app-presenters";
import type {
  ConnectorProfileSummary,
  CredentialReferenceSummary,
  ResourceAdministrationSummary,
  SessionTtlUnit,
} from "./app-model";

interface ResourceEditorModalProps {
  editingResourceCode?: string;
  editingResource?: ResourceAdministrationSummary;
  isLoading: boolean;
  close: () => void;
  submit: FormEventHandler<HTMLFormElement>;
  code: string;
  setCode: (value: string) => void;
  name: string;
  setName: (value: string) => void;
  description: string;
  setDescription: (value: string) => void;
  targetUrl: string;
  changeTargetUrl: (value: string) => void;
  isTargetAnalysisLoading: boolean;
  targetAnalysisLabel?: string;
  connectorProfileCode: string;
  changeConnectorProfile: (value: string) => void;
  connectorProfiles: ConnectorProfileSummary[];
  genericConnectorProfile: boolean;
  loginPath: string;
  setLoginPath: (value: string) => void;
  verificationPath: string;
  setVerificationPath: (value: string) => void;
  logoutPath: string;
  setLogoutPath: (value: string) => void;
  cookieNames: string;
  setCookieNames: (value: string) => void;
  usernameField: string;
  setUsernameField: (value: string) => void;
  passwordField: string;
  setPasswordField: (value: string) => void;
  allowedPaths: string;
  setAllowedPaths: (value: string) => void;
  allowedMethods: string;
  setAllowedMethods: (value: string) => void;
  credentialReferenceId: string;
  setCredentialReferenceId: (value: string) => void;
  credentialReferences: CredentialReferenceSummary[];
  ttlDefinition: { min: number; max: number; multiplier: number };
  sessionTtlValue: number;
  setSessionTtl: (value: number) => void;
  sessionTtlUnit: SessionTtlUnit;
  changeSessionTtlUnit: (value: SessionTtlUnit) => void;
  sessionUnlimited: boolean;
  setSessionUnlimited: (value: boolean) => void;
  approvalRequired: boolean;
  setApprovalRequired: (value: boolean) => void;
  criticalResource: boolean;
  setCriticalResource: (value: boolean) => void;
  policyJustification: string;
  setPolicyJustification: (value: string) => void;
  requestApprovalPolicyChange: (
    resource: ResourceAdministrationSummary,
    justification?: string,
  ) => Promise<boolean>;
  closeAfterPolicyRequest: () => void;
  connectorType: string;
  targetAnalysisError?: string;
}

export function ResourceEditorModal({
  editingResourceCode,
  editingResource,
  isLoading: isResourceActionLoading,
  close: closeResourceModal,
  submit: createResource,
  code: newResourceCode,
  setCode: setNewResourceCode,
  name: newResourceName,
  setName: setNewResourceName,
  description: newResourceDescription,
  setDescription: setNewResourceDescription,
  targetUrl: newResourceTargetUrl,
  changeTargetUrl: changeNewResourceTargetUrl,
  isTargetAnalysisLoading,
  targetAnalysisLabel,
  connectorProfileCode: newResourceConnectorProfileCode,
  changeConnectorProfile,
  connectorProfiles,
  genericConnectorProfile: isGenericConnectorProfile,
  loginPath: newResourceLoginPath,
  setLoginPath: setNewResourceLoginPath,
  verificationPath: newResourceVerificationPath,
  setVerificationPath: setNewResourceVerificationPath,
  logoutPath: newResourceLogoutPath,
  setLogoutPath: setNewResourceLogoutPath,
  cookieNames: newResourceCookieNames,
  setCookieNames: setNewResourceCookieNames,
  usernameField: newResourceUsernameField,
  setUsernameField: setNewResourceUsernameField,
  passwordField: newResourcePasswordField,
  setPasswordField: setNewResourcePasswordField,
  allowedPaths: newResourceAllowedPaths,
  setAllowedPaths: setNewResourceAllowedPaths,
  allowedMethods: newResourceAllowedMethods,
  setAllowedMethods: setNewResourceAllowedMethods,
  credentialReferenceId: newResourceCredentialReferenceId,
  setCredentialReferenceId: setNewResourceCredentialReferenceId,
  credentialReferences,
  ttlDefinition: newResourceTtlDefinition,
  sessionTtlValue: newResourceSessionTtlValue,
  setSessionTtl: setNewResourceSessionTtl,
  sessionTtlUnit: newResourceSessionTtlUnit,
  changeSessionTtlUnit: changeResourceSessionTtlUnit,
  sessionUnlimited: newResourceSessionUnlimited,
  setSessionUnlimited: setNewResourceSessionUnlimited,
  approvalRequired: newResourceApprovalRequired,
  setApprovalRequired: setNewResourceApprovalRequired,
  criticalResource: newResourceCriticalResource,
  setCriticalResource: setNewResourceCriticalResource,
  policyJustification: resourcePolicyJustification,
  setPolicyJustification: setResourcePolicyJustification,
  requestApprovalPolicyChange,
  closeAfterPolicyRequest,
  connectorType: newResourceConnectorType,
  targetAnalysisError,
}: ResourceEditorModalProps) {
  const selectedCredential = credentialReferences.find(
    (reference) => reference.id === newResourceCredentialReferenceId,
  );
  const credentialRequiresCriticalResource =
    selectedCredential?.accountType === "INTERACTIVE_ADMIN" ||
    selectedCredential?.accountType === "EMERGENCY";

  function changeCredentialReference(value: string): void {
    setNewResourceCredentialReferenceId(value);
    if (editingResourceCode) return;

    const selected = credentialReferences.find(
      (reference) => reference.id === value,
    );
    if (
      selected?.accountType === "INTERACTIVE_ADMIN" ||
      selected?.accountType === "EMERGENCY"
    ) {
      setNewResourceCriticalResource(true);
      setNewResourceApprovalRequired(true);
    }
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          closeResourceModal();
        }
      }}
    >
      <section
        className="resource-create-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="resource-create-title"
      >
        <div className="access-details-heading">
          <div>
            <h2 id="resource-create-title">
              {editingResourceCode ? "Изменить ресурс" : "Добавить ресурс"}
            </h2>
          </div>
          <button
            className="secondary modal-close"
            type="button"
            onClick={closeResourceModal}
            disabled={isResourceActionLoading}
          >
            Закрыть
          </button>
        </div>

        <form className="resource-modal-form" onSubmit={createResource}>
          <label>
            Код
            <input
              autoFocus
              type="text"
              value={newResourceCode}
              onChange={(event) => setNewResourceCode(event.target.value)}
              pattern="[a-z0-9][a-z0-9._-]+"
              minLength={2}
              maxLength={128}
              placeholder="reports"
              disabled={Boolean(editingResourceCode)}
              required
            />
          </label>
          <label>
            Название
            <input
              type="text"
              value={newResourceName}
              onChange={(event) => setNewResourceName(event.target.value)}
              minLength={2}
              maxLength={255}
              placeholder="Сервис отчётов"
              required
            />
          </label>
          <label className="resource-modal-wide-field">
            Описание (необязательно)
            <textarea
              value={newResourceDescription}
              onChange={(event) =>
                setNewResourceDescription(event.target.value)
              }
              maxLength={2000}
              rows={3}
              placeholder="Назначение ресурса"
            />
          </label>
          <label className="resource-modal-wide-field">
            URL ресурса
            <input
              type="text"
              inputMode="url"
              value={newResourceTargetUrl}
              onChange={(event) =>
                changeNewResourceTargetUrl(event.target.value)
              }
              maxLength={2000}
              placeholder="https://resource.example.test/app/ или ssh://resource.example.test:22"
              required
            />
            <span className="field-status" aria-live="polite">
              {isTargetAnalysisLoading
                ? "Проверка URL и служебных учётных записей…"
                : targetAnalysisLabel
                  ? targetAnalysisLabel
                  : "Введите URL — тип ресурса определится автоматически"}
            </span>
          </label>
          <label className="resource-modal-wide-field">
            Профиль коннектора
            <select
              value={newResourceConnectorProfileCode}
              onChange={(event) => changeConnectorProfile(event.target.value)}
              disabled={isTargetAnalysisLoading}
              required
            >
              <option value="">Определить автоматически</option>
              {connectorProfiles.map((profile) => (
                <option key={profile.code} value={profile.code}>
                  {profile.label}
                </option>
              ))}
            </select>
          </label>

          {isGenericConnectorProfile && (
            <>
              <label>
                Путь входа
                <input
                  value={newResourceLoginPath}
                  onChange={(event) =>
                    setNewResourceLoginPath(event.target.value)
                  }
                  placeholder="api/login"
                  maxLength={512}
                  required
                />
              </label>
              <label>
                Путь проверки сессии
                <input
                  value={newResourceVerificationPath}
                  onChange={(event) =>
                    setNewResourceVerificationPath(event.target.value)
                  }
                  placeholder="api/me"
                  maxLength={512}
                  required
                />
              </label>
              <label>
                Путь выхода (необязательно)
                <input
                  value={newResourceLogoutPath}
                  onChange={(event) =>
                    setNewResourceLogoutPath(event.target.value)
                  }
                  placeholder="api/logout"
                  maxLength={512}
                />
              </label>
              <label>
                Имена session cookie
                <input
                  value={newResourceCookieNames}
                  onChange={(event) =>
                    setNewResourceCookieNames(event.target.value)
                  }
                  placeholder="session_id, csrf_session"
                  maxLength={512}
                  required
                />
              </label>
              <label>
                JSON-поле логина
                <input
                  value={newResourceUsernameField}
                  onChange={(event) =>
                    setNewResourceUsernameField(event.target.value)
                  }
                  placeholder="username"
                  maxLength={64}
                  required
                />
              </label>
              <label>
                JSON-поле пароля
                <input
                  value={newResourcePasswordField}
                  onChange={(event) =>
                    setNewResourcePasswordField(event.target.value)
                  }
                  placeholder="password"
                  maxLength={64}
                  required
                />
              </label>
              <label className="resource-modal-wide-field">
                Разрешённые пути через запятую
                <input
                  value={newResourceAllowedPaths}
                  onChange={(event) =>
                    setNewResourceAllowedPaths(event.target.value)
                  }
                  placeholder="/, /api/reports"
                  maxLength={2000}
                  required
                />
              </label>
              <label className="resource-modal-wide-field">
                Разрешённые HTTP-методы через запятую
                <input
                  value={newResourceAllowedMethods}
                  onChange={(event) =>
                    setNewResourceAllowedMethods(event.target.value)
                  }
                  placeholder="GET, HEAD, POST"
                  maxLength={128}
                  required
                />
              </label>
            </>
          )}
          <label className="resource-modal-wide-field">
            Учётная запись
            <ScrollableSelect
              value={newResourceCredentialReferenceId}
              options={credentialReferences.map((reference) => ({
                value: reference.id,
                label: reference.label,
              }))}
              placeholder={
                isTargetAnalysisLoading
                  ? "Поиск учётных записей…"
                  : "Выберите учётную запись"
              }
              ariaLabel="Учётная запись ресурса"
              onChange={changeCredentialReference}
              disabled={
                isTargetAnalysisLoading || credentialReferences.length === 0
              }
            />
          </label>
          <fieldset className="resource-ttl-fields resource-modal-wide-field">
            <legend>TTL сессии</legend>
            <div className="resource-ttl-value">
              <input
                aria-label="Значение TTL сессии"
                type="number"
                min={newResourceTtlDefinition.min}
                max={newResourceTtlDefinition.max}
                value={newResourceSessionTtlValue}
                onChange={(event) =>
                  setNewResourceSessionTtl(
                    Number(event.target.value) *
                      newResourceTtlDefinition.multiplier,
                  )
                }
                disabled={
                  isResourceActionLoading || newResourceSessionUnlimited
                }
                required={!newResourceSessionUnlimited}
              />
              <select
                aria-label="Единица измерения TTL сессии"
                value={newResourceSessionTtlUnit}
                onChange={(event) =>
                  changeResourceSessionTtlUnit(
                    event.target.value as SessionTtlUnit,
                  )
                }
                disabled={
                  isResourceActionLoading || newResourceSessionUnlimited
                }
              >
                {SESSION_TTL_UNITS.map((unit) => (
                  <option key={unit.value} value={unit.value}>
                    {unit.label}
                  </option>
                ))}
              </select>
            </div>
            <label className="resource-modal-checkbox resource-ttl-unlimited">
              <span>Без ограничения времени</span>
              <input
                type="checkbox"
                checked={newResourceSessionUnlimited}
                onChange={(event) =>
                  setNewResourceSessionUnlimited(event.target.checked)
                }
                disabled={isResourceActionLoading}
              />
            </label>
          </fieldset>

          <label className="resource-modal-checkbox resource-setting-row resource-modal-wide-field">
            <span>Критический ресурс</span>
            <input
              type="checkbox"
              checked={newResourceCriticalResource}
              onChange={(event) => {
                const criticalResource = event.target.checked;
                setNewResourceCriticalResource(criticalResource);
                if (criticalResource) setNewResourceApprovalRequired(true);
              }}
              disabled={
                Boolean(editingResourceCode) ||
                credentialRequiresCriticalResource ||
                isResourceActionLoading
              }
            />
          </label>

          <label className="resource-modal-checkbox resource-setting-row resource-modal-wide-field">
            <span>Требуется согласование администратора</span>
            <input
              type="checkbox"
              checked={newResourceApprovalRequired}
              onChange={(event) =>
                setNewResourceApprovalRequired(event.target.checked)
              }
              disabled={
                newResourceCriticalResource ||
                Boolean(editingResource?.approvalPolicyLocked) ||
                isResourceActionLoading
              }
            />
          </label>

          {editingResource?.criticalResource && (
            <div className="resource-policy-locked resource-modal-wide-field">
              <div>
                <strong>Критический ресурс</strong>
              </div>
            </div>
          )}

          {editingResource?.approvalPolicyLocked &&
            !editingResource.criticalResource && (
              <div className="resource-policy-locked resource-modal-wide-field">
                <div>
                  <strong>Защищённая политика согласования</strong>
                </div>
                <label>
                  Обоснование изменения политики
                  <textarea
                    value={resourcePolicyJustification}
                    onChange={(event) =>
                      setResourcePolicyJustification(event.target.value)
                    }
                    placeholder={
                      editingResource.approvalRequired
                        ? "Почему обязательное согласование необходимо отключить"
                        : "Почему обязательное согласование необходимо включить"
                    }
                    maxLength={2000}
                  />
                </label>
                <button
                  type="button"
                  className="secondary"
                  disabled={
                    isResourceActionLoading ||
                    resourcePolicyJustification.trim().length === 0
                  }
                  onClick={() => {
                    void requestApprovalPolicyChange(
                      editingResource,
                      resourcePolicyJustification,
                    ).then((submitted) => {
                      if (!submitted) return;
                      closeAfterPolicyRequest();
                    });
                  }}
                >
                  {editingResource.approvalRequired
                    ? "Запросить отключение согласования"
                    : "Запросить включение согласования"}
                </button>
              </div>
            )}

          {targetAnalysisError && (
            <p className="resource-modal-error error-text" aria-live="polite">
              {targetAnalysisError}
            </p>
          )}

          <div className="resource-modal-actions">
            <button
              className="secondary"
              type="button"
              onClick={closeResourceModal}
              disabled={isResourceActionLoading}
            >
              Отмена
            </button>
            <button
              type="submit"
              disabled={
                isResourceActionLoading ||
                isTargetAnalysisLoading ||
                !newResourceCode ||
                !newResourceName ||
                !newResourceCredentialReferenceId ||
                !newResourceConnectorType ||
                !newResourceConnectorProfileCode ||
                !newResourceTargetUrl
              }
            >
              {isResourceActionLoading
                ? "Выполняется…"
                : editingResourceCode
                  ? "Сохранить"
                  : "Добавить"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
