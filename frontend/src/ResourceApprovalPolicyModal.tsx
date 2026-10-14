import type { FormEvent } from "react";

import type { ResourceAdministrationSummary } from "./app-model";

interface ResourceApprovalPolicyModalProps {
  resource: ResourceAdministrationSummary;
  justification: string;
  setJustification: (value: string) => void;
  isLoading: boolean;
  error?: string;
  cancel: () => void;
  submit: () => Promise<void>;
}

export function ResourceApprovalPolicyModal({
  resource,
  justification,
  setJustification,
  isLoading,
  error,
  cancel,
  submit,
}: ResourceApprovalPolicyModalProps) {
  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    void submit();
  }

  const action = resource.approvalRequired ? "отключить" : "включить";

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !isLoading) cancel();
      }}
    >
      <section
        className="access-details-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="approval-policy-change-title"
      >
        <div className="access-details-heading">
          <div>
            <p className="eyebrow">Разделение полномочий</p>
            <h2 id="approval-policy-change-title">
              Запросить изменение согласования
            </h2>
          </div>
        </div>

        <form className="user-modal-form" onSubmit={handleSubmit}>
          <p>
            Для ресурса <strong>{resource.name}</strong> требуется отдельное
            решение согласующего. Запрашиваемое действие: {action} обязательное
            согласование.
          </p>
          <label>
            Обоснование
            <textarea
              autoFocus
              value={justification}
              onChange={(event) => setJustification(event.target.value)}
              minLength={10}
              maxLength={1000}
              required
              disabled={isLoading}
              placeholder="Укажите причину изменения политики (не менее 10 символов)"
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
              disabled={isLoading}
              onClick={cancel}
            >
              Отмена
            </button>
            <button type="submit" disabled={isLoading}>
              {isLoading ? "Отправка…" : "Отправить согласующему"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
