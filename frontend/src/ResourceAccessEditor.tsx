import { useState } from "react";

import { AccessPolicyEditor } from "./AccessPolicyEditor";
import { ACCESS_WEEKDAY_OPTIONS } from "./access-policy-options";
import { ScrollableSelect } from "./ScrollableSelect";
import type {
  CredentialReferenceSummary,
  ResourceAccessAssignment,
  ResourceAdministrationSummary,
  UserResourceAccessPolicy,
} from "./app-model";
import { defaultUserAccessPolicy } from "./resource-access-policy";

interface ResourceServiceGroup {
  key: string;
  label: string;
  resources: ResourceAdministrationSummary[];
  primaryResource: ResourceAdministrationSummary;
  credentialReferences: CredentialReferenceSummary[];
}

function normalizeResourceTarget(targetUrl: string): string {
  const trimmedTarget = targetUrl.trim();

  try {
    const parsedTarget = new URL(trimmedTarget);
    const normalizedPath = parsedTarget.pathname.replace(/\/+$/, "") || "/";

    return `${parsedTarget.protocol.toLowerCase()}//${parsedTarget.host.toLowerCase()}${normalizedPath}${parsedTarget.search}`;
  } catch {
    return trimmedTarget.replace(/\/+$/, "").toLowerCase();
  }
}

function resourceServiceKey(resource: ResourceAdministrationSummary): string {
  // A critical resource is an explicit privileged entry point.  It must not be
  // merged with an ordinary resource merely because both point at the same
  // target (for example postgres-superuser-test and postgres-demo).
  if (resource.criticalResource) {
    return `critical:${resource.code}`;
  }

  const serviceTarget = resource.targetUrl
    ? normalizeResourceTarget(resource.targetUrl)
    : `code:${resource.code}`;

  return `${resource.connectorType.toLowerCase()}|${serviceTarget}`;
}

function resourceServiceLabel(
  resources: ResourceAdministrationSummary[],
): string {
  if (resources.length === 1 && resources[0].criticalResource) {
    return resources[0].name;
  }

  const connectorType = resources[0]?.connectorType;

  if (connectorType === "grafana_basic_proxy") {
    return "Grafana";
  }

  if (connectorType === "postgres_broker") {
    return "PostgreSQL: демонстрационная база данных";
  }

  if (connectorType === "ssh_broker") {
    return "SSH: сервер Linux";
  }

  if (connectorType === "mail_broker") {
    return "Outlook: электронная почта";
  }

  return (
    [...resources].sort(
      (left, right) => left.name.length - right.name.length,
    )[0]?.name ?? "Ресурс"
  );
}

function groupResourceServices(
  resources: ResourceAdministrationSummary[],
): ResourceServiceGroup[] {
  const groups = new Map<string, ResourceAdministrationSummary[]>();

  for (const resource of resources.filter((item) => item.active)) {
    const key = resourceServiceKey(resource);
    groups.set(key, [...(groups.get(key) ?? []), resource]);
  }

  return [...groups.entries()]
    .map(([key, profiles]) => {
      const sortedProfiles = profiles.sort((left, right) =>
        left.name.localeCompare(right.name, "ru"),
      );
      const preferredCode = profiles.some(
        (item) => item.code === "postgres-demo",
      )
        ? "postgres-demo"
        : profiles.some((item) => item.code === "grafana")
          ? "grafana"
          : undefined;
      const primaryResource =
        sortedProfiles.find((item) => item.code === preferredCode) ??
        sortedProfiles[0];
      const references = new Map<string, CredentialReferenceSummary>();
      for (const profile of sortedProfiles) {
        for (const reference of profile.credentialReferences ?? [
          profile.credentialReference,
        ]) {
          references.set(reference.id, reference);
        }
      }
      return {
        key,
        label: resourceServiceLabel(profiles),
        resources: sortedProfiles,
        primaryResource,
        credentialReferences: [...references.values()].sort((left, right) =>
          left.label.localeCompare(right.label, "ru"),
        ),
      };
    })
    .sort((left, right) => left.label.localeCompare(right.label, "ru"));
}

interface ResourceAccessEditorProps {
  username: string;
  resources: ResourceAdministrationSummary[];
  value: ResourceAccessAssignment[];
  onChange: (value: ResourceAccessAssignment[]) => void;
  disabled?: boolean;
  addingDisabled?: boolean;
}

export function ResourceAccessEditor({
  username,
  resources,
  value,
  onChange,
  disabled = false,
  addingDisabled = false,
}: ResourceAccessEditorProps) {
  const [selectedServiceKey, setSelectedServiceKey] = useState("");
  const [selectedCredentialReferenceId, setSelectedCredentialReferenceId] =
    useState("");
  const [policyResourceCode, setPolicyResourceCode] = useState<string>();
  const assignedCodes = new Set(value.map((item) => item.resourceCode));
  const normalizedUsername = username.trim().toLowerCase();
  const serviceGroups = groupResourceServices(resources).map((group) =>
    group.primaryResource.connectorType === "postgres_broker"
      ? {
          ...group,
          credentialReferences: group.credentialReferences.filter(
            (reference) =>
              reference.ownerUsername?.trim().toLowerCase() ===
              normalizedUsername,
          ),
        }
      : group,
  );
  const resourcesByCode = new Map(
    resources.map((resource) => [resource.code, resource]),
  );
  const availableServices = serviceGroups.filter(
    (group) => !group.resources.some((item) => assignedCodes.has(item.code)),
  );
  const selectedService = availableServices.find(
    (group) => group.key === selectedServiceKey,
  );
  const effectiveCredentialReferenceId =
    selectedService?.primaryResource.connectorType === "postgres_broker"
      ? (selectedService.credentialReferences[0]?.id ?? "")
      : selectedCredentialReferenceId;
  const policyAssignment = value.find(
    (assignment) => assignment.resourceCode === policyResourceCode,
  );
  const policyResource = policyResourceCode
    ? resourcesByCode.get(policyResourceCode)
    : undefined;

  function addResource(
    resourceCode: string,
    credentialReferenceId: string,
  ): void {
    const resource = resourcesByCode.get(resourceCode);

    if (!resourceCode || !resource || assignedCodes.has(resourceCode)) {
      return;
    }

    onChange([
      ...value,
      {
        resourceCode,
        credentialReferenceId,
        accessLevel: "standard",
        accessPolicy: defaultUserAccessPolicy(),
      },
    ]);
    setSelectedServiceKey("");
    setSelectedCredentialReferenceId("");
  }

  function removeResource(resourceCode: string): void {
    onChange(value.filter((item) => item.resourceCode !== resourceCode));
    if (policyResourceCode === resourceCode) {
      setPolicyResourceCode(undefined);
    }
  }

  function changeCredentialProfile(
    resourceCode: string,
    credentialReferenceId: string,
  ): void {
    if (!credentialReferenceId) {
      return;
    }

    onChange(
      value.map((item) =>
        item.resourceCode === resourceCode
          ? { ...item, credentialReferenceId }
          : item,
      ),
    );
  }

  function changeAccessPolicy(
    resourceCode: string,
    patch: Partial<UserResourceAccessPolicy>,
  ): void {
    onChange(
      value.map((item) =>
        item.resourceCode === resourceCode
          ? {
              ...item,
              accessPolicy: { ...item.accessPolicy, ...patch },
            }
          : item,
      ),
    );
  }

  return (
    <div className="resource-access-editor">
      <div className="resource-access-picker-grid">
        <label className="resource-picker">
          Сервис
          <ScrollableSelect
            value={selectedServiceKey}
            options={availableServices.map((group) => ({
              value: group.key,
              label: group.label,
            }))}
            placeholder={
              availableServices.length === 0
                ? "Все доступные сервисы уже добавлены"
                : "Выберите сервис"
            }
            ariaLabel="Выберите сервис"
            disabled={
              disabled || addingDisabled || availableServices.length === 0
            }
            onChange={(serviceKey) => {
              setSelectedServiceKey(serviceKey);
              const service = availableServices.find(
                (group) => group.key === serviceKey,
              );
              setSelectedCredentialReferenceId(
                service?.primaryResource.connectorType === "postgres_broker"
                  ? (service.credentialReferences[0]?.id ?? "")
                  : "",
              );
            }}
          />
        </label>

        {selectedService &&
          selectedService.primaryResource.connectorType !== "postgres_broker" && (
            <label className="resource-picker">
              Учётная запись
              <ScrollableSelect
                value={selectedCredentialReferenceId}
                options={selectedService.credentialReferences.map((item) => ({
                  value: item.id,
                  label: item.label,
                }))}
                placeholder="Выберите учётную запись"
                ariaLabel={`Учётная запись для ${selectedService.label}`}
                disabled={disabled || addingDisabled}
                onChange={setSelectedCredentialReferenceId}
              />
            </label>
          )}

        {selectedService?.primaryResource.connectorType === "postgres_broker" && (
          <div className="resource-picker">
            <span>Персональная учётная запись</span>
            <small>
              {selectedService.credentialReferences[0]?.label ??
                `Для пользователя ${normalizedUsername || "не задан"} не зарегистрирована учётная запись PostgreSQL`}
            </small>
          </div>
        )}

        {selectedService && (
          <button
            className="resource-access-add"
            type="button"
            disabled={
              disabled || addingDisabled || !effectiveCredentialReferenceId
            }
            onClick={() =>
              addResource(
                selectedService.primaryResource.code,
                effectiveCredentialReferenceId,
              )
            }
          >
            Добавить ресурс
          </button>
        )}
      </div>

      <div className="resource-access-list" aria-live="polite">
        {value.map((assignment) => {
          const resource = resourcesByCode.get(assignment.resourceCode);
          const service = serviceGroups.find((group) =>
            group.resources.some(
              (item) => item.code === assignment.resourceCode,
            ),
          );
          const assignedCredential = service?.credentialReferences.find(
            (reference) => reference.id === assignment.credentialReferenceId,
          );
          const usesPersonalPostgresAccount =
            service?.primaryResource.connectorType === "postgres_broker";
          return (
            <div className="resource-access-item" key={assignment.resourceCode}>
              <div className="resource-access-name">
                <strong>
                  {service?.label ?? resource?.name ?? assignment.resourceCode}
                </strong>
                {!resource?.active && <span>Ресурс отключён</span>}
              </div>
              {service && !usesPersonalPostgresAccount && (
                <label>
                  Учётная запись
                  <ScrollableSelect
                    value={assignment.credentialReferenceId}
                    options={service.credentialReferences.map((item) => ({
                      value: item.id,
                      label: item.label,
                    }))}
                    placeholder="Выберите учётную запись"
                    ariaLabel={`Учётная запись для ${service.label}`}
                    disabled={disabled}
                    onChange={(credentialReferenceId) =>
                      changeCredentialProfile(
                        assignment.resourceCode,
                        credentialReferenceId,
                      )
                    }
                  />
                </label>
              )}
              {usesPersonalPostgresAccount && (
                <p>
                  <small>
                    Персональная учётная запись:{" "}
                    {assignedCredential?.label ??
                      `для пользователя ${normalizedUsername} не зарегистрирована`}
                  </small>
                </p>
              )}
              <div className="resource-access-actions">
                <button
                  className="resource-policy-toggle"
                  type="button"
                  disabled={disabled}
                  onClick={() => setPolicyResourceCode(assignment.resourceCode)}
                >
                  Условия доступа
                </button>
                <button
                  className="resource-remove"
                  type="button"
                  disabled={disabled}
                  aria-label={`Убрать доступ к ресурсу ${resource?.name ?? assignment.resourceCode}`}
                  onClick={() => removeResource(assignment.resourceCode)}
                >
                  Убрать
                </button>
              </div>
            </div>
          );
        })}
        {value.length === 0 && (
          <p className="resource-access-empty">
            Доступ к ресурсам не назначен.
          </p>
        )}
      </div>

      {policyAssignment && (
        <div
          className="nested-modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget && !disabled) {
              setPolicyResourceCode(undefined);
            }
          }}
        >
          <section
            className="user-policy-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="user-policy-title"
          >
            <div className="access-details-heading">
              <div>
                <h2 id="user-policy-title">
                  {policyResource?.name ?? policyAssignment.resourceCode}
                </h2>
              </div>
              <button
                className="secondary modal-close"
                type="button"
                disabled={disabled}
                onClick={() => setPolicyResourceCode(undefined)}
              >
                Закрыть
              </button>
            </div>

            <AccessPolicyEditor
              timezone={policyAssignment.accessPolicy.timezone}
              startHour={policyAssignment.accessPolicy.startHour}
              endHour={policyAssignment.accessPolicy.endHour}
              allowedWeekdays={policyAssignment.accessPolicy.allowedWeekdays}
              sessionTtlSeconds={policyResource?.sessionTtlSeconds ?? 300}
              showSessionTtl={false}
              disabled={disabled}
              onTimezoneChange={(timezone) =>
                changeAccessPolicy(policyAssignment.resourceCode, { timezone })
              }
              onStartHourChange={(startHour) =>
                changeAccessPolicy(policyAssignment.resourceCode, { startHour })
              }
              onEndHourChange={(endHour) =>
                changeAccessPolicy(policyAssignment.resourceCode, { endHour })
              }
              onAllowedWeekdaysChange={(allowedWeekdays) =>
                changeAccessPolicy(policyAssignment.resourceCode, {
                  allowedWeekdays,
                })
              }
              onSessionTtlSecondsChange={() => undefined}
              onFullDayAccess={() =>
                changeAccessPolicy(policyAssignment.resourceCode, {
                  startHour: 0,
                  endHour: 24,
                  allowedWeekdays: ACCESS_WEEKDAY_OPTIONS.map(
                    (option) => option.value,
                  ),
                })
              }
            />

            <div className="resource-modal-actions">
              <button
                type="button"
                disabled={disabled}
                onClick={() => setPolicyResourceCode(undefined)}
              >
                Готово
              </button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
