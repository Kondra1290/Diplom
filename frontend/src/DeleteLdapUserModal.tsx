import type { FormEvent } from "react";

interface DeleteLdapUserModalProps {
  username: string;
  isLoading: boolean;
  error?: string;
  cancel: () => void;
  confirm: () => Promise<void>;
}

export function DeleteLdapUserModal({
  username,
  isLoading,
  error,
  cancel,
  confirm,
}: DeleteLdapUserModalProps) {
  function submit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    void confirm();
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !isLoading) {
          cancel();
        }
      }}
    >
      <section
        className="access-details-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="user-delete-title"
      >
        <div className="access-details-heading">
          <div>
            <p className="eyebrow">Пользователи</p>
            <h2 id="user-delete-title">Удалить пользователя {username}?</h2>
          </div>
        </div>

        <form className="user-modal-form" onSubmit={submit}>
          <p>
            Учётная запись будет удалена из LDAP, а её активные сессии будут
            немедленно закрыты. Отменить это действие нельзя.
          </p>

          {error && (
            <p className="user-modal-feedback error-text" role="alert">
              {error}
            </p>
          )}

          <div className="resource-modal-actions">
            <button
              className="secondary"
              type="button"
              autoFocus
              disabled={isLoading}
              onClick={cancel}
            >
              Отмена
            </button>
            <button className="danger" type="submit" disabled={isLoading}>
              {isLoading ? "Удаление…" : "Удалить пользователя"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
