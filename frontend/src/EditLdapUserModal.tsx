import type { FormEventHandler } from "react";

import { ResourceAccessEditor } from "./ResourceAccessEditor";
import type {
  ResourceAccessAssignment,
  ResourceAdministrationSummary,
} from "./app-model";
import { hasValidUserAccessPolicies } from "./resource-access-policy";

interface EditLdapUserModalProps {
  currentUsername: string;
  editingUsername: string;
  resources: ResourceAdministrationSummary[];
  resourceAccesses: ResourceAccessAssignment[];
  setResourceAccesses: (value: ResourceAccessAssignment[]) => void;
  systemAdministrator: boolean;
  setSystemAdministrator: (value: boolean) => void;
  isLoading: boolean;
  error?: string;
  cancel: () => void;
  updateUserAccess: FormEventHandler<HTMLFormElement>;
}

export function EditLdapUserModal({
  currentUsername,
  editingUsername,
  resources: adminResources,
  resourceAccesses: editingUserResourceAccesses,
  setResourceAccesses: setEditingUserResourceAccesses,
  systemAdministrator: editingUserSystemAdministrator,
  setSystemAdministrator: setEditingUserSystemAdministrator,
  isLoading: isUserActionLoading,
  error: userAdminError,
  cancel: cancelEditingUser,
  updateUserAccess,
}: EditLdapUserModalProps) {
  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          cancelEditingUser();
        }
      }}
    >
      <section
        className="user-management-modal user-access-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="user-access-title"
      >
        <div className="access-details-heading">
          <div>
            <p className="eyebrow">Изменение прав доступа</p>
            <h2 id="user-access-title">Пользователь {editingUsername}</h2>
          </div>
          <button
            className="secondary modal-close"
            type="button"
            disabled={isUserActionLoading}
            onClick={cancelEditingUser}
          >
            Закрыть
          </button>
        </div>

        <form className="user-modal-form" onSubmit={updateUserAccess}>
          <fieldset className="user-role-fields">
            <legend>Роль в системе</legend>
            <label className="inline-checkbox-label">
              <span>Системный администратор — доступ к Консоли управления</span>
              <input
                type="checkbox"
                checked={editingUserSystemAdministrator}
                onChange={(event) =>
                  setEditingUserSystemAdministrator(event.target.checked)
                }
                disabled={
                  isUserActionLoading ||
                  editingUsername === currentUsername ||
                  (!editingUserSystemAdministrator &&
                    editingUserResourceAccesses.length > 0)
                }
              />
            </label>
            {editingUsername === currentUsername && (
              <small>
                Нельзя снять роль администратора у текущей учётной записи.
              </small>
            )}
            {editingUsername !== currentUsername &&
              editingUserResourceAccesses.length > 0 && (
                <small>
                  Чтобы предоставить доступ к Консоли управления, сначала
                  удалите все назначенные ресурсы.
                </small>
              )}
          </fieldset>

          <fieldset className="user-resource-fields">
            <legend>Доступ к ресурсам</legend>
            {editingUserSystemAdministrator && (
              <small>
                Системному администратору нельзя назначать защищённые ресурсы.
                Снимите роль администратора, чтобы выбрать ресурс.
              </small>
            )}
            <ResourceAccessEditor
              username={editingUsername}
              resources={adminResources}
              value={editingUserResourceAccesses}
              onChange={setEditingUserResourceAccesses}
              disabled={isUserActionLoading}
              addingDisabled={editingUserSystemAdministrator}
            />
          </fieldset>

          {userAdminError && (
            <p className="user-modal-feedback error-text">{userAdminError}</p>
          )}

          <div className="resource-modal-actions">
            <button
              className="secondary"
              type="button"
              disabled={isUserActionLoading}
              onClick={cancelEditingUser}
            >
              Отмена
            </button>
            <button
              type="submit"
              disabled={
                isUserActionLoading ||
                (editingUserSystemAdministrator &&
                  editingUserResourceAccesses.length > 0) ||
                !hasValidUserAccessPolicies(editingUserResourceAccesses)
              }
            >
              {isUserActionLoading ? "Выполняется…" : "Сохранить права"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
