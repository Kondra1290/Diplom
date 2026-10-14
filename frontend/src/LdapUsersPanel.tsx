import { ScrollableTable, TablePagination } from "./TablePagination";
import type {
  LdapUserAdministrationSummary,
  ResourceAdministrationSummary,
} from "./app-model";
import {
  describeUserAccess,
  getUserAccessLabels,
} from "./resource-access-labels";

interface LdapUsersPanelProps {
  currentUsername: string;
  users: LdapUserAdministrationSummary[];
  resources: ResourceAdministrationSummary[];
  pages: {
    currentPage: number;
    pageCount: number;
    pageRows: LdapUserAdministrationSummary[];
    setPage: (page: number) => void;
  };
  isLoading: boolean;
  error?: string;
  message?: string;
  openCreateUserModal: () => void;
  refreshUsers: () => void;
  setAccessDetailsUsername: (username: string) => void;
  startEditingUser: (user: LdapUserAdministrationSummary) => void;
  terminateUserSessions: (username: string) => Promise<void>;
  requestUserRemoval: (username: string) => void;
}

export function LdapUsersPanel({
  currentUsername,
  users: adminUsers,
  resources: adminResources,
  pages: userPages,
  isLoading: isUserActionLoading,
  error: userAdminError,
  message: userAdminMessage,
  openCreateUserModal,
  refreshUsers: refreshAdminUsers,
  setAccessDetailsUsername,
  startEditingUser,
  terminateUserSessions,
  requestUserRemoval,
}: LdapUsersPanelProps) {
  return (
    <section className="admin-panel" id="ldap-users">
      <div className="audit-heading">
        <div>
          {/* <p className="eyebrow">Только для администратора</p> */}
          <h2>Пользователи</h2>
        </div>
        <div className="catalog-heading-actions">
          <button
            type="button"
            onClick={openCreateUserModal}
            disabled={isUserActionLoading}
          >
            Добавить пользователя
          </button>
          <button
            className="secondary"
            type="button"
            onClick={refreshAdminUsers}
            disabled={isUserActionLoading}
          >
            Обновить
          </button>
        </div>
      </div>

      {userAdminError && (
        <p className="certificate-feedback error-text">{userAdminError}</p>
      )}
      {userAdminMessage && (
        <p className="certificate-feedback success-text">{userAdminMessage}</p>
      )}

      <ScrollableTable
        className="user-table-wrap"
        ariaLabel="Пользователи"
        resetKey={`${userPages.currentPage}:${adminUsers.length}`}
      >
        <table className="user-table">
          <colgroup>
            <col className="user-column-username" />
            <col className="user-column-name" />
            <col className="user-column-role" />
            <col className="user-column-access" />
            <col className="user-column-actions" />
          </colgroup>
          <thead>
            <tr>
              <th>Пользователь</th>
              <th>Имя</th>
              <th>Роль</th>
              <th>Права доступа</th>
              <th>Действие</th>
            </tr>
          </thead>
          <tbody>
            {userPages.pageRows.map((user) => (
              <tr key={user.username}>
                <td>
                  <code className="serial-number">{user.username}</code>
                </td>
                <td>{user.displayName}</td>
                <td>
                  <span
                    className={`result-tag ${
                      user.canManageSystem || user.role === "admin"
                        ? "result-ALLOW"
                        : "result-SUCCESS"
                    }`}
                  >
                    {user.canManageSystem
                      ? "SYSTEM ADMIN"
                      : user.role === "admin"
                        ? "PRIVILEGED USER"
                        : "USER"}
                  </span>
                </td>
                <td>
                  <div className="user-access-summary">
                    <span
                      title={getUserAccessLabels(user, adminResources).join(
                        ", ",
                      )}
                    >
                      {describeUserAccess(user, adminResources)}
                    </span>
                    <button
                      className="secondary table-action access-details-button"
                      type="button"
                      onClick={() => setAccessDetailsUsername(user.username)}
                    >
                      Показать все права
                    </button>
                  </div>
                </td>
                <td>
                  <div className="table-action-group">
                    <button
                      className="secondary table-action"
                      type="button"
                      disabled={isUserActionLoading}
                      onClick={() => startEditingUser(user)}
                    >
                      Изменить
                    </button>
                    <button
                      className="secondary table-action"
                      type="button"
                      disabled={isUserActionLoading}
                      onClick={() => void terminateUserSessions(user.username)}
                    >
                      Завершить сессии
                    </button>
                    <button
                      className="danger table-action"
                      type="button"
                      disabled={
                        isUserActionLoading || user.username === currentUsername
                      }
                      title={
                        user.username === currentUsername
                          ? "Нельзя удалить пользователя текущей административной сессии"
                          : undefined
                      }
                      onClick={() => requestUserRemoval(user.username)}
                    >
                      Удалить
                    </button>
                  </div>
                </td>
              </tr>
            ))}
            {adminUsers.length === 0 && (
              <tr>
                <td colSpan={5}>Пользователи не найдены.</td>
              </tr>
            )}
          </tbody>
        </table>
      </ScrollableTable>
      <TablePagination
        ariaLabel="Страницы пользователей"
        currentPage={userPages.currentPage}
        pageCount={userPages.pageCount}
        onPageChange={userPages.setPage}
      />
    </section>
  );
}
