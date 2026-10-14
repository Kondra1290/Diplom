import type {
  LdapUserAdministrationSummary,
  ResourceAdministrationSummary,
} from "./app-model";
import { getUserAccessLabels } from "./resource-access-labels";

interface UserAccessDetailsModalProps {
  user: LdapUserAdministrationSummary;
  resources: ResourceAdministrationSummary[];
  close: () => void;
}

export function UserAccessDetailsModal({
  user: accessDetailsUser,
  resources: adminResources,
  close,
}: UserAccessDetailsModalProps) {
  return (
    <div className="modal-backdrop" role="presentation">
      <section
        className="access-details-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="access-details-title"
      >
        <div className="access-details-heading">
          <div>
            <p className="eyebrow">Назначенные ресурсы</p>
            <h2 id="access-details-title">
              Права пользователя {accessDetailsUser.username}
            </h2>
          </div>
          <button
            className="secondary modal-close"
            type="button"
            aria-label="Закрыть список прав"
            onClick={close}
          >
            Закрыть
          </button>
        </div>
        <div className="access-details-list">
          {getUserAccessLabels(accessDetailsUser, adminResources).map(
            (label, index) => (
              <div
                className="access-details-item"
                key={accessDetailsUser.resourceAccesses[index].resourceCode}
              >
                {label}
              </div>
            ),
          )}
          {accessDetailsUser.resourceAccesses.length === 0 && (
            <p className="resource-access-empty">
              Доступ к ресурсам не назначен.
            </p>
          )}
        </div>
      </section>
    </div>
  );
}
