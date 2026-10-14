import type { FormEventHandler } from "react";

import { ResourceAccessEditor } from "./ResourceAccessEditor";
import type {
  ResourceAccessAssignment,
  ResourceAdministrationSummary,
} from "./app-model";
import { hasValidUserAccessPolicies } from "./resource-access-policy";

interface CreateLdapUserModalProps {
  resources: ResourceAdministrationSummary[];
  resourceAccesses: ResourceAccessAssignment[];
  setResourceAccesses: (value: ResourceAccessAssignment[]) => void;
  username: string;
  setUsername: (value: string) => void;
  surname: string;
  setSurname: (value: string) => void;
  firstName: string;
  setFirstName: (value: string) => void;
  middleName: string;
  setMiddleName: (value: string) => void;
  systemAdministrator: boolean;
  setSystemAdministrator: (value: boolean) => void;
  isLoading: boolean;
  error?: string;
  close: () => void;
  createUser: FormEventHandler<HTMLFormElement>;
}

export function CreateLdapUserModal({
  resources: adminResources,
  resourceAccesses: newUserResourceAccesses,
  setResourceAccesses: setNewUserResourceAccesses,
  username: newUsername,
  setUsername: setNewUsername,
  surname: newUserSurname,
  setSurname: setNewUserSurname,
  firstName: newUserFirstName,
  setFirstName: setNewUserFirstName,
  middleName: newUserMiddleName,
  setMiddleName: setNewUserMiddleName,
  systemAdministrator: newUserSystemAdministrator,
  setSystemAdministrator: setNewUserSystemAdministrator,
  isLoading: isUserActionLoading,
  error: userAdminError,
  close: closeCreateUserModal,
  createUser,
}: CreateLdapUserModalProps) {
  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          closeCreateUserModal();
        }
      }}
    >
      <section
        className="user-management-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="user-create-title"
      >
        <div className="access-details-heading">
          <div>
            <p className="eyebrow">Пользователи</p>
            <h2 id="user-create-title">Добавить пользователя</h2>
          </div>
          <button
            className="secondary modal-close"
            type="button"
            onClick={closeCreateUserModal}
            disabled={isUserActionLoading}
          >
            Закрыть
          </button>
        </div>

        <form className="user-modal-form" onSubmit={createUser}>
          <fieldset className="user-identity-fields">
            <legend>Данные пользователя</legend>
            <label>
              Пользователь
              <input
                autoFocus
                type="text"
                value={newUsername}
                onChange={(event) => setNewUsername(event.target.value)}
                pattern="[A-Za-z0-9]+"
                title="Только латинские буквы и цифры"
                minLength={1}
                maxLength={64}
                placeholder="sidorov01"
                autoComplete="off"
                required
              />
            </label>
            <label>
              Фамилия
              <input
                type="text"
                value={newUserSurname}
                onChange={(event) => setNewUserSurname(event.target.value)}
                pattern="[A-Za-zА-Яа-яЁё]+"
                title="Только кириллические или латинские буквы"
                minLength={1}
                maxLength={128}
                placeholder="Сидоров"
                required
              />
            </label>
            <label>
              Имя
              <input
                type="text"
                value={newUserFirstName}
                onChange={(event) => setNewUserFirstName(event.target.value)}
                pattern="[A-Za-zА-Яа-яЁё]+"
                title="Только кириллические или латинские буквы"
                minLength={1}
                maxLength={128}
                placeholder="Семён"
                required
              />
            </label>
            <label>
              Отчество (необязательно)
              <input
                type="text"
                value={newUserMiddleName}
                onChange={(event) => setNewUserMiddleName(event.target.value)}
                pattern="[A-Za-zА-Яа-яЁё]+"
                title="Только кириллические или латинские буквы"
                minLength={1}
                maxLength={128}
                placeholder="Сергеевич"
              />
            </label>
          </fieldset>

          <fieldset className="user-role-fields">
            <legend>Роль в системе</legend>
            <label className="inline-checkbox-label">
              <span>Системный администратор — доступ к Консоли управления</span>
              <input
                type="checkbox"
                checked={newUserSystemAdministrator}
                onChange={(event) =>
                  setNewUserSystemAdministrator(event.target.checked)
                }
                disabled={
                  isUserActionLoading ||
                  (!newUserSystemAdministrator &&
                    newUserResourceAccesses.length > 0)
                }
              />
            </label>
            {newUserResourceAccesses.length > 0 && (
              <small>
                Чтобы предоставить доступ к Консоли управления, сначала удалите
                все назначенные ресурсы.
              </small>
            )}
          </fieldset>

          <fieldset className="user-resource-fields">
            <legend>Доступ к ресурсам</legend>
            {newUserSystemAdministrator && (
              <small>
                Системному администратору нельзя назначать защищённые ресурсы.
                Снимите роль администратора, чтобы выбрать ресурс.
              </small>
            )}
            <ResourceAccessEditor
              username={newUsername}
              resources={adminResources}
              value={newUserResourceAccesses}
              onChange={setNewUserResourceAccesses}
              disabled={isUserActionLoading}
              addingDisabled={newUserSystemAdministrator}
            />
          </fieldset>

          {userAdminError && (
            <p className="user-modal-feedback error-text">{userAdminError}</p>
          )}

          <div className="resource-modal-actions">
            <button
              className="secondary"
              type="button"
              onClick={closeCreateUserModal}
              disabled={isUserActionLoading}
            >
              Отмена
            </button>
            <button
              type="submit"
              disabled={
                isUserActionLoading ||
                !newUsername ||
                !newUserFirstName ||
                !newUserSurname ||
                (newUserSystemAdministrator &&
                  newUserResourceAccesses.length > 0) ||
                !hasValidUserAccessPolicies(newUserResourceAccesses)
              }
            >
              {isUserActionLoading ? "Выполняется…" : "Добавить"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
