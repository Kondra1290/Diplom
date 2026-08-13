import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import "./App.css";

const API_URL = (
  import.meta.env.VITE_API_URL ?? "https://localhost:3000"
).replace(/\/+$/, "");
const AUDIT_PAGE_SIZE = 30;

interface AccessAllowedResponse {
  allowed: true;
  correlationId: string;
  resource: string;
  session: {
    sessionId: string;
    expiresAt: string;
    launchUrl: string;
  };
}

interface ActiveAccessSessionResponse {
  correlationId: string;
  resource: string;
  session: AccessAllowedResponse["session"];
}

interface ErrorResponse {
  correlationId?: string;
  message?: string | string[];
  reason?: string;
}

class HttpRequestError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "HttpRequestError";
    this.status = status;
  }
}

interface ResourceSummary {
  code: string;
  name: string;
  description: string | null;
  allowedAction: string;
  connectorType: string;
  sessionTtlSeconds: number;
}

interface CurrentIdentity {
  username: string;
  displayName: string;
  groups: string[];
  role: "admin" | "user";
  canManageSystem: boolean;
}

interface AuditLogSummary {
  id: string;
  createdAt: string;
  correlationId: string;
  eventType: string;
  result: string;
  actorUsername: string;
  objectName: string | null;
}

interface CertificateRevocationSummary {
  serialNumber: string;
  commonName: string | null;
  status: "ACTIVE" | "SUSPENDED" | "REVOKED" | "EXPIRED" | "NOT_YET_VALID";
  validFrom: string;
  validTo: string;
  revokedAt: string | null;
  restoredAt: string | null;
}

interface ResourceAdministrationSummary {
  code: string;
  name: string;
  description: string | null;
  credentialReference: CredentialReferenceSummary;
  allowedAction: string;
  connectorType: string;
  targetUrl: string | null;
  sessionTtlSeconds: number;
  active: boolean;
  createdAt: string;
  updatedAt: string;
}

interface CredentialReferenceSummary {
  id: string;
  label: string;
}

interface CredentialRotationSummary {
  id: string;
  resourceCode: string;
  supported: boolean;
  configured: boolean;
  status: "NEVER" | "RUNNING" | "SUCCEEDED" | "FAILED" | "RECOVERY_REQUIRED";
  actorUsername: string | null;
  startedAt: string | null;
  completedAt: string | null;
  message: string | null;
}

function credentialRotationStatusLabel(
  status: CredentialRotationSummary["status"] | undefined,
): string {
  return (
    {
      NEVER: "Не выполнялась",
      RUNNING: "Выполняется",
      SUCCEEDED: "Успешно",
      FAILED: "Ошибка с откатом",
      RECOVERY_REQUIRED: "Требуется восстановление",
    }[status ?? "NEVER"] ?? "Не выполнялась"
  );
}

interface LdapUserAdministrationSummary {
  username: string;
  displayName: string;
  surname: string;
  groups: string[];
  role: "admin" | "user";
  canManageSystem: boolean;
  postgresAccess: "none" | "read_only" | "read_write";
  resourceAccesses: ResourceAccessAssignment[];
}

interface ResourceAccessAssignment {
  resourceCode: string;
  accessLevel: "standard" | "read_only" | "read_write";
}

function getUserAccessLabels(
  user: LdapUserAdministrationSummary,
  resources: ResourceAdministrationSummary[],
): string[] {
  const resourcesByCode = new Map(
    resources.map((resource) => [resource.code, resource]),
  );

  return user.resourceAccesses.map((assignment) => {
    const name =
      resourcesByCode.get(assignment.resourceCode)?.name ??
      assignment.resourceCode;
    if (assignment.accessLevel === "read_only") {
      return `${name}: просмотр`;
    }
    if (assignment.accessLevel === "read_write") {
      return `${name}: просмотр и изменение`;
    }
    return name;
  });
}

function describeUserAccess(
  user: LdapUserAdministrationSummary,
  resources: ResourceAdministrationSummary[],
): string {
  const labels = getUserAccessLabels(user, resources);
  if (labels.length === 0) {
    return "Нет доступа";
  }

  const visibleLabels = labels.slice(0, 2).join(", ");
  return labels.length > 2 ? `${visibleLabels}, …` : visibleLabels;
}

interface ResourceAccessEditorProps {
  resources: ResourceAdministrationSummary[];
  value: ResourceAccessAssignment[];
  onChange: (value: ResourceAccessAssignment[]) => void;
  disabled?: boolean;
}

function ResourceAccessEditor({
  resources,
  value,
  onChange,
  disabled = false,
}: ResourceAccessEditorProps) {
  const assignedCodes = new Set(value.map((item) => item.resourceCode));
  const availableResources = resources.filter(
    (resource) => resource.active && !assignedCodes.has(resource.code),
  );
  const resourcesByCode = new Map(
    resources.map((resource) => [resource.code, resource]),
  );

  function addResource(resourceCode: string): void {
    if (!resourceCode || assignedCodes.has(resourceCode)) {
      return;
    }

    onChange([
      ...value,
      {
        resourceCode,
        accessLevel:
          resourceCode === "postgres-demo" ? "read_only" : "standard",
      },
    ]);
  }

  function removeResource(resourceCode: string): void {
    onChange(value.filter((item) => item.resourceCode !== resourceCode));
  }

  function changeAccessLevel(
    resourceCode: string,
    accessLevel: ResourceAccessAssignment["accessLevel"],
  ): void {
    onChange(
      value.map((item) =>
        item.resourceCode === resourceCode ? { ...item, accessLevel } : item,
      ),
    );
  }

  return (
    <div className="resource-access-editor">
      <label className="resource-picker">
        Добавить доступ к ресурсу
        <select
          value=""
          disabled={disabled || availableResources.length === 0}
          onChange={(event) => addResource(event.target.value)}
        >
          <option value="">
            {availableResources.length === 0
              ? "Все доступные ресурсы уже добавлены"
              : "Выберите ресурс"}
          </option>
          {availableResources.map((resource) => (
            <option key={resource.code} value={resource.code}>
              {resource.name}
            </option>
          ))}
        </select>
      </label>

      <div className="resource-access-list" aria-live="polite">
        {value.map((assignment) => {
          const resource = resourcesByCode.get(assignment.resourceCode);
          return (
            <div className="resource-access-item" key={assignment.resourceCode}>
              <div className="resource-access-name">
                <strong>{resource?.name ?? assignment.resourceCode}</strong>
                {!resource?.active && <span>Ресурс отключён</span>}
              </div>
              {assignment.resourceCode === "postgres-demo" && (
                <label>
                  Уровень доступа
                  <select
                    value={assignment.accessLevel}
                    disabled={disabled}
                    onChange={(event) =>
                      changeAccessLevel(
                        assignment.resourceCode,
                        event.target.value as "read_only" | "read_write",
                      )
                    }
                  >
                    <option value="read_only">Только просмотр</option>
                    <option value="read_write">Просмотр и изменение</option>
                  </select>
                </label>
              )}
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
          );
        })}
        {value.length === 0 && (
          <p className="resource-access-empty">
            Доступ к ресурсам не назначен.
          </p>
        )}
      </div>
    </div>
  );
}

function readErrorMessage(status: number, payload: ErrorResponse): string {
  if (status === 401) {
    return "Клиентский сертификат не предъявлен или не прошёл проверку.";
  }

  if (status === 403) {
    return "Доступ к выбранному ресурсу запрещён.";
  }

  if (status === 503) {
    return "Сервис временно недоступен.";
  }

  if (Array.isArray(payload.message)) {
    return payload.message.join(" ");
  }

  return payload.message ?? `Ошибка HTTP ${status}.`;
}

async function getJson<T>(path: string): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, {
    cache: "no-store",
  });
  const payload = (await response.json()) as T | ErrorResponse;

  if (!response.ok) {
    throw new Error(
      readErrorMessage(response.status, payload as ErrorResponse),
    );
  }

  return payload as T;
}

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, {
    method: "POST",
    cache: "no-store",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  const payload = (await response.json()) as T | ErrorResponse;

  if (!response.ok) {
    throw new Error(
      readErrorMessage(response.status, payload as ErrorResponse),
    );
  }

  return payload as T;
}

async function patchJson<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, {
    method: "PATCH",
    cache: "no-store",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  const payload = (await response.json()) as T | ErrorResponse;

  if (!response.ok) {
    throw new Error(
      readErrorMessage(response.status, payload as ErrorResponse),
    );
  }

  return payload as T;
}

async function deleteRequest(path: string): Promise<void> {
  const response = await fetch(`${API_URL}${path}`, {
    method: "DELETE",
    cache: "no-store",
  });

  if (!response.ok) {
    const payload = (await response.json()) as ErrorResponse;
    throw new HttpRequestError(
      response.status,
      readErrorMessage(response.status, payload),
    );
  }
}

function App() {
  const normalizedPath = window.location.pathname.replace(/\/+$/, "") || "/";
  const isAdminConsole = normalizedPath === "/admin";
  const [resources, setResources] = useState<ResourceSummary[]>([]);
  const [resource, setResource] = useState("");
  const [action, setAction] = useState("open_session");
  const [identity, setIdentity] = useState<CurrentIdentity | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogSummary[]>([]);
  const [revocations, setRevocations] = useState<
    CertificateRevocationSummary[]
  >([]);
  const [adminResources, setAdminResources] = useState<
    ResourceAdministrationSummary[]
  >([]);
  const [credentialReferences, setCredentialReferences] = useState<
    CredentialReferenceSummary[]
  >([]);
  const [credentialRotations, setCredentialRotations] = useState<
    CredentialRotationSummary[]
  >([]);
  const [adminUsers, setAdminUsers] = useState<LdapUserAdministrationSummary[]>(
    [],
  );
  const [catalogError, setCatalogError] = useState<string>();
  const [auditError, setAuditError] = useState<string>();
  const [auditActorFilter, setAuditActorFilter] = useState("");
  const [auditEventFilter, setAuditEventFilter] = useState("");
  const [auditResultFilter, setAuditResultFilter] = useState("");
  const [auditFromFilter, setAuditFromFilter] = useState("");
  const [auditToFilter, setAuditToFilter] = useState("");
  const [auditOffset, setAuditOffset] = useState(0);
  const [certificateError, setCertificateError] = useState<string>();
  const [certificateMessage, setCertificateMessage] = useState<string>();
  const [certificateUsername, setCertificateUsername] = useState("");
  const [certificateValidityDays, setCertificateValidityDays] = useState(365);
  const [certificatePfxPassword, setCertificatePfxPassword] = useState("");
  const [certificatePfxPasswordAgain, setCertificatePfxPasswordAgain] =
    useState("");
  const [resourceAdminError, setResourceAdminError] = useState<string>();
  const [resourceAdminMessage, setResourceAdminMessage] = useState<string>();
  const [userAdminError, setUserAdminError] = useState<string>();
  const [userAdminMessage, setUserAdminMessage] = useState<string>();
  const [newUsername, setNewUsername] = useState("");
  const [newUserFirstName, setNewUserFirstName] = useState("");
  const [newUserMiddleName, setNewUserMiddleName] = useState("");
  const [newUserSurname, setNewUserSurname] = useState("");
  const [newUserResourceAccesses, setNewUserResourceAccesses] = useState<
    ResourceAccessAssignment[]
  >([]);
  const [editingUsername, setEditingUsername] = useState<string>();
  const [accessDetailsUsername, setAccessDetailsUsername] = useState<string>();
  const [editingUserResourceAccesses, setEditingUserResourceAccesses] =
    useState<ResourceAccessAssignment[]>([]);
  const [newResourceCode, setNewResourceCode] = useState("");
  const [newResourceName, setNewResourceName] = useState("");
  const [newResourceDescription, setNewResourceDescription] = useState("");
  const [newResourceCredentialReferenceId, setNewResourceCredentialReferenceId] =
    useState("");
  const [newResourceConnectorType, setNewResourceConnectorType] =
    useState("http_basic");
  const [newResourceTargetUrl, setNewResourceTargetUrl] = useState("");
  const [newResourceSessionTtl, setNewResourceSessionTtl] = useState(300);
  const [isCatalogLoading, setIsCatalogLoading] = useState(true);
  const [result, setResult] = useState<AccessAllowedResponse | null>(null);
  const [hasRequestedAccess, setHasRequestedAccess] = useState(false);
  const [sessionSecondsRemaining, setSessionSecondsRemaining] = useState(0);
  const [sessionNotice, setSessionNotice] = useState<string>();
  const [correlationId, setCorrelationId] = useState<string>();
  const [error, setError] = useState<string>();
  const [sessionActionError, setSessionActionError] = useState<string>();
  const [isLoading, setIsLoading] = useState(false);
  const [isCertificateActionLoading, setIsCertificateActionLoading] =
    useState(false);
  const [isResourceActionLoading, setIsResourceActionLoading] = useState(false);
  const [rotatingResourceCode, setRotatingResourceCode] = useState<string>();
  const [isUserActionLoading, setIsUserActionLoading] = useState(false);
  const accessDetailsUser = adminUsers.find(
    (user) => user.username === accessDetailsUsername,
  );

  useEffect(() => {
    let cancelled = false;

    async function loadContext() {
      try {
        const currentIdentity = await getJson<CurrentIdentity>("/ldap/me");

        if (!isAdminConsole && currentIdentity.canManageSystem) {
          window.location.replace("/admin");
          return;
        }

        const availableResources = isAdminConsole
          ? []
          : await getJson<ResourceSummary[]>("/resources");

        if (cancelled) {
          return;
        }

        if (!isAdminConsole) {
          setResources(availableResources);
        }
        setIdentity(currentIdentity);

        if (availableResources.length > 0) {
          setResource(availableResources[0].code);
          setAction(availableResources[0].allowedAction);
        }

        if (!isAdminConsole) {
          const activeSessions =
            await getJson<ActiveAccessSessionResponse[]>("/access/sessions");
          const restoredSession = activeSessions.find((session) =>
            availableResources.some(
              (resourceItem) => resourceItem.code === session.resource,
            ),
          );

          if (cancelled) {
            return;
          }

          if (restoredSession) {
            const restoredResource = availableResources.find(
              (resourceItem) => resourceItem.code === restoredSession.resource,
            );
            setResource(restoredSession.resource);
            setAction(restoredResource?.allowedAction ?? "open_session");
            setResult({ allowed: true, ...restoredSession });
            setCorrelationId(restoredSession.correlationId);
            setHasRequestedAccess(true);
          }
        }

        if (isAdminConsole && currentIdentity.canManageSystem) {
          try {
            const logs = await getJson<AuditLogSummary[]>(
              `/audit?limit=${AUDIT_PAGE_SIZE}`,
            );

            if (!cancelled) {
              setAuditLogs(logs);
            }
          } catch (loadAuditError: unknown) {
            if (!cancelled) {
              setAuditError(
                loadAuditError instanceof Error
                  ? loadAuditError.message
                  : "Не удалось загрузить журнал аудита.",
              );
            }
          }

          try {
            const certificateRevocations = await getJson<
              CertificateRevocationSummary[]
            >("/admin/client-certificates");

            if (!cancelled) {
              setRevocations(certificateRevocations);
            }
          } catch (loadCertificateError: unknown) {
            if (!cancelled) {
              setCertificateError(
                loadCertificateError instanceof Error
                  ? loadCertificateError.message
                  : "Не удалось загрузить реестр отзыва сертификатов.",
              );
            }
          }

          try {
            const [catalog, references, rotations] = await Promise.all([
              getJson<ResourceAdministrationSummary[]>("/admin/resources"),
              getJson<CredentialReferenceSummary[]>(
                "/admin/resources/credential-references",
              ),
              getJson<CredentialRotationSummary[]>(
                "/admin/resources/rotations",
              ),
            ]);

            if (!cancelled) {
              setAdminResources(catalog);
              setCredentialReferences(references);
              setCredentialRotations(rotations);
              setNewResourceCredentialReferenceId(
                (current) => current || references[0]?.id || "",
              );
            }
          } catch (loadResourceError: unknown) {
            if (!cancelled) {
              setResourceAdminError(
                loadResourceError instanceof Error
                  ? loadResourceError.message
                  : "Не удалось загрузить административный каталог ресурсов.",
              );
            }
          }

          try {
            const users =
              await getJson<LdapUserAdministrationSummary[]>("/admin/users");

            if (!cancelled) {
              setAdminUsers(users);
            }
          } catch (loadUserError: unknown) {
            if (!cancelled) {
              setUserAdminError(
                loadUserError instanceof Error
                  ? loadUserError.message
                  : "Не удалось загрузить пользователей LDAP.",
              );
            }
          }
        }
      } catch (loadError: unknown) {
        if (!cancelled) {
          setCatalogError(
            loadError instanceof TypeError
              ? "Не удалось подключиться к backend по mTLS."
              : loadError instanceof Error
                ? loadError.message
                : "Не удалось загрузить контекст пользователя.",
          );
        }
      } finally {
        if (!cancelled) {
          setIsCatalogLoading(false);
        }
      }
    }

    void loadContext();

    return () => {
      cancelled = true;
    };
  }, [isAdminConsole]);

  useEffect(() => {
    if (!isAdminConsole && identity?.canManageSystem) {
      window.location.replace("/admin");
    }
  }, [identity, isAdminConsole]);

  useEffect(() => {
    if (!result) {
      return;
    }

    const updateRemainingTime = () => {
      const seconds = Math.max(
        0,
        Math.ceil(
          (new Date(result.session.expiresAt).getTime() - Date.now()) / 1000,
        ),
      );
      setSessionSecondsRemaining(seconds);

      if (seconds === 0) {
        setResult(null);
        setSessionNotice("Срок действия сессии истёк.");
      }
    };

    updateRemainingTime();
    const intervalId = window.setInterval(updateRemainingTime, 1000);

    return () => {
      window.clearInterval(intervalId);
    };
  }, [result]);

  function buildAuditQuery(offset = auditOffset): URLSearchParams {
    const parameters = new URLSearchParams({
      limit: String(AUDIT_PAGE_SIZE),
      offset: String(offset),
    });

    if (auditActorFilter.trim()) {
      parameters.set("actorUsername", auditActorFilter.trim());
    }

    if (auditEventFilter) {
      parameters.set("eventType", auditEventFilter);
    }

    if (auditResultFilter) {
      parameters.set("result", auditResultFilter);
    }

    if (auditFromFilter) {
      parameters.set("from", new Date(auditFromFilter).toISOString());
    }

    if (auditToFilter) {
      parameters.set("to", new Date(auditToFilter).toISOString());
    }

    return parameters;
  }

  async function refreshAudit(nextOffset = auditOffset): Promise<void> {
    if (identity?.role !== "admin") {
      return;
    }

    try {
      const parameters = buildAuditQuery(nextOffset);
      setAuditLogs(
        await getJson<AuditLogSummary[]>(`/audit?${parameters.toString()}`),
      );
      setAuditOffset(nextOffset);
      setAuditError(undefined);
    } catch (refreshError: unknown) {
      setAuditError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить журнал аудита.",
      );
    }
  }

  async function applyAuditFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await refreshAudit(0);
  }

  async function exportAudit(): Promise<void> {
    try {
      const parameters = buildAuditQuery(0);
      parameters.delete("limit");
      parameters.delete("offset");
      const response = await fetch(
        `${API_URL}/audit/export?${parameters.toString()}`,
        { cache: "no-store" },
      );

      if (!response.ok) {
        const payload = (await response.json()) as ErrorResponse;
        throw new Error(readErrorMessage(response.status, payload));
      }

      const blob = await response.blob();
      const downloadUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = downloadUrl;
      link.download = `audit-${new Date().toISOString().slice(0, 10)}.csv`;
      link.click();
      URL.revokeObjectURL(downloadUrl);
      setAuditError(undefined);
    } catch (exportError: unknown) {
      setAuditError(
        exportError instanceof Error
          ? exportError.message
          : "Не удалось экспортировать журнал аудита.",
      );
    }
  }

  async function refreshRevocations(): Promise<void> {
    if (!identity?.canManageSystem) {
      return;
    }

    try {
      setRevocations(
        await getJson<CertificateRevocationSummary[]>(
          "/admin/client-certificates",
        ),
      );
      setCertificateError(undefined);
    } catch (refreshError: unknown) {
      setCertificateError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить реестр отзыва сертификатов.",
      );
    }
  }

  async function refreshAdminResources(): Promise<void> {
    if (!identity?.canManageSystem) {
      return;
    }

    try {
      const [catalog, references, rotations] = await Promise.all([
        getJson<ResourceAdministrationSummary[]>("/admin/resources"),
        getJson<CredentialReferenceSummary[]>(
          "/admin/resources/credential-references",
        ),
        getJson<CredentialRotationSummary[]>("/admin/resources/rotations"),
      ]);
      setAdminResources(catalog);
      setCredentialReferences(references);
      setCredentialRotations(rotations);
      setNewResourceCredentialReferenceId(
        (current) => current || references[0]?.id || "",
      );
      setResourceAdminError(undefined);
    } catch (refreshError: unknown) {
      setResourceAdminError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить каталог ресурсов.",
      );
    }
  }

  async function refreshAdminUsers(): Promise<void> {
    if (!identity?.canManageSystem) {
      return;
    }

    try {
      setAdminUsers(
        await getJson<LdapUserAdministrationSummary[]>("/admin/users"),
      );
      setUserAdminError(undefined);
    } catch (refreshError: unknown) {
      setUserAdminError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить список пользователей LDAP.",
      );
    }
  }

  async function createUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setIsUserActionLoading(true);
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);

    try {
      const created = await postJson<LdapUserAdministrationSummary>(
        "/admin/users",
        {
          username: newUsername,
          firstName: newUserFirstName,
          middleName: newUserMiddleName.trim() || undefined,
          surname: newUserSurname,
          resourceAccesses: newUserResourceAccesses,
        },
      );

      setUserAdminMessage(
        `Пользователь ${created.username} создан. Теперь выпустите клиентский сертификат с CN=${created.username}.`,
      );
      setNewUsername("");
      setNewUserFirstName("");
      setNewUserMiddleName("");
      setNewUserSurname("");
      setNewUserResourceAccesses([]);
      await Promise.all([refreshAdminUsers(), refreshAudit()]);
    } catch (requestError: unknown) {
      setUserAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось создать пользователя LDAP.",
      );
    } finally {
      setIsUserActionLoading(false);
    }
  }

  async function removeUser(username: string): Promise<void> {
    if (
      !window.confirm(
        `Удалить пользователя ${username}? Его активные сессии будут немедленно закрыты.`,
      )
    ) {
      return;
    }

    setIsUserActionLoading(true);
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);

    try {
      await deleteRequest(`/admin/users/${encodeURIComponent(username)}`);
      setUserAdminMessage(
        `Пользователь ${username} удалён из LDAP и больше не может создавать сессии доступа.`,
      );
      await Promise.all([refreshAdminUsers(), refreshAudit()]);
    } catch (requestError: unknown) {
      setUserAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось удалить пользователя LDAP.",
      );
    } finally {
      setIsUserActionLoading(false);
    }
  }

  function startEditingUser(user: LdapUserAdministrationSummary): void {
    setEditingUsername(user.username);
    setEditingUserResourceAccesses(user.resourceAccesses);
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);
  }

  function cancelEditingUser(): void {
    setEditingUsername(undefined);
  }

  async function updateUserAccess(
    event: FormEvent<HTMLFormElement>,
  ): Promise<void> {
    event.preventDefault();

    if (!editingUsername) {
      return;
    }

    setIsUserActionLoading(true);
    setUserAdminError(undefined);
    setUserAdminMessage(undefined);

    try {
      const updated = await patchJson<LdapUserAdministrationSummary>(
        `/admin/users/${encodeURIComponent(editingUsername)}/access`,
        {
          resourceAccesses: editingUserResourceAccesses,
        },
      );
      setUserAdminMessage(`Права пользователя ${updated.username} изменены.`);
      setEditingUsername(undefined);
      await Promise.all([refreshAdminUsers(), refreshAudit()]);
    } catch (requestError: unknown) {
      setUserAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось изменить права пользователя.",
      );
    } finally {
      setIsUserActionLoading(false);
    }
  }

  async function refreshResourceCatalog(): Promise<ResourceSummary[]> {
    try {
      const availableResources = await getJson<ResourceSummary[]>("/resources");
      setResources(availableResources);
      setCatalogError(undefined);
      setResource((currentResource) => {
        if (availableResources.some((item) => item.code === currentResource)) {
          return currentResource;
        }

        const replacement = availableResources[0];
        setAction(replacement?.allowedAction ?? "open_session");
        setResult(null);
        setSessionSecondsRemaining(0);
        setCorrelationId(undefined);
        setSessionActionError(undefined);

        if (currentResource) {
          setError(undefined);
          setSessionNotice(
            "Выбранный ресурс отключён администратором. Активная сессия завершена.",
          );
        }

        return replacement?.code ?? "";
      });

      return availableResources;
    } catch (refreshError: unknown) {
      setCatalogError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить каталог ресурсов.",
      );
      return [];
    }
  }

  useEffect(() => {
    if (isAdminConsole) {
      return;
    }

    let refreshInProgress = false;
    const refresh = () => {
      if (refreshInProgress) {
        return;
      }

      refreshInProgress = true;
      void refreshResourceCatalog().finally(() => {
        refreshInProgress = false;
      });
    };
    const refreshWhenVisible = () => {
      if (document.visibilityState === "visible") {
        refresh();
      }
    };
    const timer = window.setInterval(refresh, 5_000);

    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refreshWhenVisible);

    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refreshWhenVisible);
    };
  }, [isAdminConsole]);

  async function createResource(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setIsResourceActionLoading(true);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);

    try {
      const created = await postJson<ResourceAdministrationSummary>(
        "/admin/resources",
        {
          code: newResourceCode,
          name: newResourceName,
          description: newResourceDescription,
          credentialReferenceId: newResourceCredentialReferenceId,
          allowedAction: "open_session",
          connectorType: newResourceConnectorType,
          targetUrl: newResourceTargetUrl,
          sessionTtlSeconds: newResourceSessionTtl,
          active: true,
        },
      );

      setResourceAdminMessage(`Ресурс ${created.code} добавлен в каталог.`);
      setNewResourceCode("");
      setNewResourceName("");
      setNewResourceDescription("");
      setNewResourceCredentialReferenceId(credentialReferences[0]?.id ?? "");
      setNewResourceConnectorType("http_basic");
      setNewResourceTargetUrl("");
      setNewResourceSessionTtl(300);
      await Promise.all([
        refreshAdminResources(),
        refreshResourceCatalog(),
        refreshAudit(),
      ]);
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось добавить ресурс.",
      );
    } finally {
      setIsResourceActionLoading(false);
    }
  }

  async function setResourceActive(code: string, active: boolean) {
    setIsResourceActionLoading(true);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);

    try {
      const updated = await patchJson<ResourceAdministrationSummary>(
        `/admin/resources/${encodeURIComponent(code)}`,
        { active },
      );

      setResourceAdminMessage(
        `Ресурс ${updated.code} ${updated.active ? "включён" : "отключён"}.`,
      );
      await Promise.all([
        refreshAdminResources(),
        refreshResourceCatalog(),
        refreshAudit(),
      ]);
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось изменить состояние ресурса.",
      );
    } finally {
      setIsResourceActionLoading(false);
    }
  }

  async function rotateResourceCredential(code: string) {
    setRotatingResourceCode(code);
    setResourceAdminError(undefined);
    setResourceAdminMessage(undefined);

    try {
      const rotation = await postJson<CredentialRotationSummary>(
        `/admin/resources/${encodeURIComponent(code)}/rotate`,
        {},
      );
      setResourceAdminMessage(
        rotation.status === "SUCCEEDED"
          ? `Учётные данные ресурса ${code} успешно изменены.`
          : rotation.message || "Ротация завершена.",
      );
      await Promise.all([refreshAdminResources(), refreshAudit()]);
    } catch (requestError: unknown) {
      setResourceAdminError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось изменить учётные данные ресурса.",
      );
      await refreshAdminResources();
    } finally {
      setRotatingResourceCode(undefined);
    }
  }

  async function issueCertificate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCertificateError(undefined);
    setCertificateMessage(undefined);

    if (!certificateUsername) {
      setCertificateError("Выберите пользователя.");
      return;
    }

    if (certificatePfxPassword.length < 12) {
      setCertificateError("Пароль PFX должен содержать не менее 12 символов.");
      return;
    }

    if (certificatePfxPassword !== certificatePfxPasswordAgain) {
      setCertificateError("Пароли PFX не совпадают.");
      return;
    }

    setIsCertificateActionLoading(true);

    try {
      const response = await fetch(
        `${API_URL}/admin/client-certificates/issue`,
        {
          method: "POST",
          credentials: "include",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: certificateUsername,
            pfxPassword: certificatePfxPassword,
            validityDays: certificateValidityDays,
          }),
        },
      );

      if (!response.ok) {
        const payload = (await response.json()) as ErrorResponse;
        throw new HttpRequestError(
          response.status,
          readErrorMessage(response.status, payload),
        );
      }

      const pfx = await response.blob();
      const downloadUrl = URL.createObjectURL(pfx);
      const link = document.createElement("a");
      link.href = downloadUrl;
      link.download = `${certificateUsername}.pfx`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(downloadUrl);

      setCertificateMessage(
        `Новый сертификат для ${certificateUsername} выпущен и загружен.`,
      );
      setCertificatePfxPassword("");
      setCertificatePfxPasswordAgain("");
      await Promise.all([refreshRevocations(), refreshAudit()]);
    } catch (requestError: unknown) {
      setCertificateError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось выпустить клиентский сертификат.",
      );
    } finally {
      setCertificatePfxPassword("");
      setCertificatePfxPasswordAgain("");
      setIsCertificateActionLoading(false);
    }
  }

  async function suspendCertificate(serialNumber: string) {
    setIsCertificateActionLoading(true);
    setCertificateError(undefined);
    setCertificateMessage(undefined);

    try {
      const result = await postJson<CertificateRevocationSummary>(
        "/admin/client-certificates/suspend",
        { serialNumber },
      );

      setCertificateMessage(
        `Действие сертификата ${result.commonName ?? result.serialNumber} временно приостановлено.`,
      );
      await Promise.all([refreshRevocations(), refreshAudit()]);
    } catch (requestError: unknown) {
      setCertificateError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось приостановить сертификат.",
      );
    } finally {
      setIsCertificateActionLoading(false);
    }
  }

  async function revokeCertificate(serialNumber: string) {
    if (
      !window.confirm(
        "Окончательно отозвать сертификат? Восстановить его будет невозможно.",
      )
    ) {
      return;
    }

    setIsCertificateActionLoading(true);
    setCertificateError(undefined);
    setCertificateMessage(undefined);

    try {
      const result = await postJson<CertificateRevocationSummary>(
        "/admin/client-certificates/revoke",
        { serialNumber },
      );

      setCertificateMessage(
        `Сертификат ${result.commonName ?? result.serialNumber} отозван.`,
      );
      await Promise.all([refreshRevocations(), refreshAudit()]);
    } catch (requestError: unknown) {
      setCertificateError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось отозвать сертификат.",
      );
    } finally {
      setIsCertificateActionLoading(false);
    }
  }

  async function restoreCertificate(serialNumber: string) {
    setIsCertificateActionLoading(true);
    setCertificateError(undefined);
    setCertificateMessage(undefined);

    try {
      const result = await postJson<CertificateRevocationSummary>(
        "/admin/client-certificates/restore",
        { serialNumber },
      );

      setCertificateMessage(
        `Сертификат ${result.commonName ?? result.serialNumber} восстановлен.`,
      );
      await Promise.all([refreshRevocations(), refreshAudit()]);
    } catch (requestError: unknown) {
      setCertificateError(
        requestError instanceof Error
          ? requestError.message
          : "Не удалось восстановить сертификат.",
      );
    } finally {
      setIsCertificateActionLoading(false);
    }
  }

  async function requestAccess(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setHasRequestedAccess(true);
    setIsLoading(true);
    setResult(null);
    setSessionSecondsRemaining(0);
    setSessionNotice(undefined);
    setError(undefined);
    setCorrelationId(undefined);
    setSessionActionError(undefined);

    try {
      const response = await fetch(`${API_URL}/access/request`, {
        method: "POST",
        cache: "no-store",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ resource, action }),
      });
      const payload = (await response.json()) as
        AccessAllowedResponse | ErrorResponse;

      if (!response.ok) {
        const denied = payload as ErrorResponse;
        setCorrelationId(denied.correlationId);
        throw new Error(readErrorMessage(response.status, denied));
      }

      setResult(payload as AccessAllowedResponse);
      setCorrelationId((payload as AccessAllowedResponse).correlationId);
      await refreshAudit();
    } catch (requestError: unknown) {
      setError(
        requestError instanceof TypeError
          ? "Не удалось подключиться к backend. Проверьте запуск HTTPS и доверие к локальному CA."
          : requestError instanceof Error
            ? requestError.message
            : "Неизвестная ошибка запроса.",
      );
    } finally {
      setIsLoading(false);
    }
  }

  function changeResource(code: string) {
    const selected = resources.find((item) => item.code === code);

    setResource(code);
    setAction(selected?.allowedAction ?? "open_session");
    setHasRequestedAccess(false);
    setResult(null);
    setSessionSecondsRemaining(0);
    setSessionNotice(undefined);
    setError(undefined);
    setCorrelationId(undefined);
    setSessionActionError(undefined);
  }

  async function openResource(): Promise<void> {
    if (!result) {
      return;
    }

    const availableResources = await refreshResourceCatalog();

    if (!availableResources.some((item) => item.code === result.resource)) {
      setResult(null);
      setSessionSecondsRemaining(0);
      setSessionActionError(undefined);
      setError("Ресурс отключён администратором системы.");
      return;
    }

    window.open(`${API_URL}${result.session.launchUrl}`, "_blank", "noopener");
  }

  async function closeSession(): Promise<void> {
    if (!result) {
      return;
    }

    setSessionActionError(undefined);

    try {
      await deleteRequest(
        `/access/sessions/${encodeURIComponent(result.session.sessionId)}`,
      );
      setResult(null);
      setSessionSecondsRemaining(0);
      setError(undefined);
      setSessionActionError(undefined);
      setSessionNotice("Сессия доступа завершена.");
      await refreshAudit();
    } catch (closeError: unknown) {
      if (closeError instanceof HttpRequestError && closeError.status === 404) {
        setResult(null);
        setSessionSecondsRemaining(0);
        setError(undefined);
        setSessionActionError(undefined);
        setSessionNotice("Сессия уже завершена.");
        await Promise.all([refreshResourceCatalog(), refreshAudit()]);
        return;
      }

      setSessionActionError(
        closeError instanceof Error
          ? closeError.message
          : "Не удалось завершить сессию доступа.",
      );
    }
  }

  return (
    <main className={`shell${isAdminConsole ? " admin-shell" : ""}`}>
      <header className="header">
        <div className="brand-mark" aria-hidden="true">
          PM
        </div>
        <div>
          <p className="eyebrow">Password Manager</p>
          <h1>
            {isAdminConsole
              ? "Консоль управления"
              : "Доступ к защищённым ресурсам"}
          </h1>
        </div>
        <div className="identity-status">
          <span className="certificate-status">mTLS</span>
          {identity && (
            <span className="identity-name">
              {identity.displayName} ·{" "}
              {identity.canManageSystem
                ? "system administrator"
                : identity.role === "admin"
                  ? "privileged resource user"
                  : "user"}
            </span>
          )}
        </div>
      </header>

      {!isAdminConsole && isCatalogLoading && (
        <section className="panel console-state" aria-live="polite">
          <p className="eyebrow">Проверка сертификата</p>
          <h2>Определяем доступный интерфейс…</h2>
        </section>
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <section className="admin-navigation" aria-labelledby="admin-title">
          <div>
            <p className="eyebrow">Консоль управления</p>
            <h2 id="admin-title">Управление Password Manager</h2>
            <p>
              Отдельная консоль для управления пользователями, ресурсами,
              сертификатами и журналом аудита.
            </p>
          </div>
          <nav aria-label="Разделы администрирования">
            <a href="#ldap-users">Пользователи</a>
            <a href="#resource-catalog">Каталог ресурсов</a>
            <a href="#certificate-revocations">Сертификаты</a>
            <a href="#audit-log">Журнал аудита</a>
          </nav>
        </section>
      )}

      {isAdminConsole && isCatalogLoading && (
        <section className="panel console-state" aria-live="polite">
          <p className="eyebrow">Проверка полномочий</p>
          <h2>Загрузка административной консоли…</h2>
        </section>
      )}

      {isAdminConsole && !isCatalogLoading && !identity?.canManageSystem && (
        <section className="panel console-state">
          <div className="message error-message">
            <strong>Доступ к консоли запрещён</strong>
            <p>
              Требуется действительный клиентский сертификат пользователя из
              специальной LDAP-группы администраторов системы.
            </p>
          </div>
          {catalogError && <p className="audit-error">{catalogError}</p>}
        </section>
      )}

      {!isAdminConsole && !isCatalogLoading && !identity?.canManageSystem && (
        <div
          className={`content-grid ${hasRequestedAccess ? "" : "result-hidden"}`}
        >
          <section className="panel">
            <div className="panel-heading">
              <div>
                <p className="eyebrow">Новый запрос</p>
                <h2>Выберите ресурс</h2>
              </div>
              <span className="step">01</span>
            </div>

            {catalogError && (
              <div className="message error-message">
                <strong>Каталог недоступен</strong>
                <p>{catalogError}</p>
              </div>
            )}

            <form onSubmit={requestAccess}>
              <label>
                Ресурс
                <select
                  value={resource}
                  onChange={(event) => changeResource(event.target.value)}
                  required
                  disabled={isCatalogLoading || resources.length === 0}
                >
                  {resources.length === 0 && (
                    <option value="">
                      {isCatalogLoading
                        ? "Загрузка каталога…"
                        : "Нет доступных ресурсов"}
                    </option>
                  )}
                  {resources.map((item) => (
                    <option key={item.code} value={item.code}>
                      {item.name}
                    </option>
                  ))}
                </select>
              </label>

              <button
                type="submit"
                disabled={isLoading || isCatalogLoading || !resource}
              >
                {isLoading ? "Открываем сессию…" : "Получить доступ"}
              </button>
            </form>
          </section>

          {hasRequestedAccess && (
            <section className="panel result-panel" aria-live="polite">
              <div className="panel-heading">
                <div>
                  <p className="eyebrow">Результат</p>
                  <h2>Решение системы</h2>
                </div>
                <span className="step">02</span>
              </div>

              {isLoading && !result && !error && !sessionNotice && (
                <div className="empty-state">
                  <p>Обработка запроса…</p>
                </div>
              )}

              {!result && !error && sessionNotice && (
                <div className="message success-message">
                  <strong>Сессия завершена</strong>
                  <p>{sessionNotice}</p>
                </div>
              )}

              {error && (
                <div className="message error-message">
                  <strong>Доступ не получен</strong>
                  <p>{error}</p>
                </div>
              )}

              {result && (
                <div className="session-card">
                  <div className="message success-message">
                    <strong>Сессия доступа готова</strong>
                    <p>До завершения сессии: {sessionSecondsRemaining} сек.</p>
                  </div>
                  {sessionActionError && (
                    <div className="message error-message">
                      <strong>Не удалось завершить сессию</strong>
                      <p>{sessionActionError}</p>
                    </div>
                  )}
                  <div className="session-actions">
                    <button type="button" onClick={openResource}>
                      Открыть ресурс
                    </button>
                    <button
                      className="secondary"
                      type="button"
                      onClick={() => void closeSession()}
                    >
                      Завершить сессию
                    </button>
                  </div>
                </div>
              )}

              {correlationId && (
                <p className="correlation">
                  Correlation ID <code>{correlationId}</code>
                </p>
              )}
            </section>
          )}
        </div>
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <section className="admin-panel" id="ldap-users">
          <div className="audit-heading">
            <div>
              <p className="eyebrow">Только для администратора</p>
              <h2>Пользователи</h2>
            </div>
            <button
              className="secondary"
              type="button"
              onClick={refreshAdminUsers}
              disabled={isUserActionLoading}
            >
              Обновить
            </button>
          </div>

          <p className="admin-description">
            Пользователь идентифицируется по CN клиентского сертификата. Пароль
            LDAP не создаётся и не используется. После добавления выпустите
            сертификат с тем же именем; при удалении активные сессии
            закрываются, а последующие запросы отклоняются.
          </p>

          <form className="user-form" onSubmit={createUser}>
            <fieldset className="user-identity-fields">
              <legend>Данные пользователя</legend>
              <label>
                Пользователь
                <input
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

            <fieldset className="user-resource-fields">
              <legend>Доступ к ресурсам</legend>
              <ResourceAccessEditor
                resources={adminResources}
                value={newUserResourceAccesses}
                onChange={setNewUserResourceAccesses}
                disabled={isUserActionLoading}
              />
            </fieldset>

            <button
              className="user-submit"
              type="submit"
              disabled={
                isUserActionLoading ||
                !newUsername ||
                !newUserFirstName ||
                !newUserSurname
              }
            >
              {isUserActionLoading ? "Выполняется…" : "Добавить пользователя"}
            </button>
          </form>

          {editingUsername && (
            <form className="user-access-form" onSubmit={updateUserAccess}>
              <div className="user-access-heading">
                <p className="eyebrow">Изменение прав доступа</p>
                <strong>{editingUsername}</strong>
              </div>
              <ResourceAccessEditor
                resources={adminResources}
                value={editingUserResourceAccesses}
                onChange={setEditingUserResourceAccesses}
                disabled={isUserActionLoading}
              />
              <div className="table-action-group">
                <button type="submit" disabled={isUserActionLoading}>
                  Сохранить права
                </button>
                <button
                  className="secondary"
                  type="button"
                  disabled={isUserActionLoading}
                  onClick={cancelEditingUser}
                >
                  Отмена
                </button>
              </div>
            </form>
          )}

          {userAdminError && (
            <p className="certificate-feedback error-text">{userAdminError}</p>
          )}
          {userAdminMessage && (
            <p className="certificate-feedback success-text">
              {userAdminMessage}
            </p>
          )}

          <div className="user-table-wrap">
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
                {adminUsers.map((user) => (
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
                          onClick={() =>
                            setAccessDetailsUsername(user.username)
                          }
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
                          className="danger table-action"
                          type="button"
                          disabled={
                            isUserActionLoading ||
                            user.username === identity.username
                          }
                          onClick={() => void removeUser(user.username)}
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
          </div>
        </section>
      )}

      {accessDetailsUser && (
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
                onClick={() => setAccessDetailsUsername(undefined)}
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
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <section className="admin-panel" id="resource-catalog">
          <div className="audit-heading">
            <div>
              <p className="eyebrow">Только для администратора</p>
              <h2>Каталог ресурсов</h2>
            </div>
            <button
              className="secondary"
              type="button"
              onClick={refreshAdminResources}
              disabled={isResourceActionLoading}
            >
              Обновить
            </button>
          </div>

          <p className="admin-description">
            Добавьте ресурс и выберите заранее зарегистрированную служебную
            учётную запись. Значения секретов и их расположение недоступны в
            консоли управления.
          </p>

          <form className="resource-form" onSubmit={createResource}>
            <label>
              Код
              <input
                type="text"
                value={newResourceCode}
                onChange={(event) => setNewResourceCode(event.target.value)}
                pattern="[a-z0-9][a-z0-9._-]+"
                minLength={2}
                maxLength={128}
                placeholder="reports"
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
            <label>
              Служебная учётная запись
              <select
                value={newResourceCredentialReferenceId}
                onChange={(event) =>
                  setNewResourceCredentialReferenceId(event.target.value)
                }
                required
              >
                <option value="">Выберите учётную запись</option>
                {credentialReferences.map((reference) => (
                  <option key={reference.id} value={reference.id}>
                    {reference.label}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Тип коннектора
              <select
                value={newResourceConnectorType}
                onChange={(event) =>
                  setNewResourceConnectorType(event.target.value)
                }
              >
                <option value="http_basic">HTTP Basic</option>
                <option value="demo_cookie_proxy">Demo Cookie Proxy</option>
                <option value="grafana_basic_proxy">Grafana Basic Proxy</option>
                <option value="postgres_broker">PostgreSQL Broker</option>
              </select>
            </label>
            <label>
              URL ресурса
              <input
                type="url"
                value={newResourceTargetUrl}
                onChange={(event) =>
                  setNewResourceTargetUrl(event.target.value)
                }
                maxLength={2000}
                placeholder="https://192.168.56.11:8443/app/"
                required
              />
            </label>
            <label>
              TTL сессии, сек.
              <input
                type="number"
                value={newResourceSessionTtl}
                onChange={(event) =>
                  setNewResourceSessionTtl(Number(event.target.value))
                }
                min={60}
                max={3600}
                required
              />
            </label>
            <label className="resource-description-field">
              Описание
              <input
                type="text"
                value={newResourceDescription}
                onChange={(event) =>
                  setNewResourceDescription(event.target.value)
                }
                maxLength={2000}
                placeholder="Назначение ресурса"
              />
            </label>
            <button
              type="submit"
              disabled={
                isResourceActionLoading ||
                !newResourceCode ||
                !newResourceName ||
                !newResourceCredentialReferenceId ||
                !newResourceTargetUrl
              }
            >
              {isResourceActionLoading ? "Выполняется…" : "Добавить ресурс"}
            </button>
          </form>

          {resourceAdminError && (
            <p className="certificate-feedback error-text">
              {resourceAdminError}
            </p>
          )}
          {resourceAdminMessage && (
            <p className="certificate-feedback success-text">
              {resourceAdminMessage}
            </p>
          )}

          <div className="audit-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Код</th>
                  <th>Название</th>
                  <th>Учётные данные</th>
                  <th>Целевой URL</th>
                  <th>Статус</th>
                  <th>Ротация</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {adminResources.map((item) => {
                  const rotation = credentialRotations.find(
                    (entry) => entry.resourceCode === item.code,
                  );

                  return (
                  <tr key={item.code}>
                    <td>
                      <code className="serial-number">{item.code}</code>
                    </td>
                    <td>{item.name}</td>
                    <td>{item.credentialReference.label}</td>
                    <td>
                      <code className="serial-number">
                        {item.targetUrl ?? "не настроен"}
                      </code>
                    </td>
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
                      <span
                        className={`result-tag ${
                          rotation?.status === "SUCCEEDED"
                            ? "result-SUCCESS"
                            : rotation?.status === "FAILED" ||
                                rotation?.status === "RECOVERY_REQUIRED"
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
                          disabled={isResourceActionLoading || Boolean(rotatingResourceCode)}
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
                            rotation?.status === "RUNNING"
                          }
                          onClick={() => void rotateResourceCredential(item.code)}
                        >
                          {rotatingResourceCode === item.code
                            ? "Ротация…"
                            : "Сменить пароль"}
                        </button>
                      </div>
                    </td>
                  </tr>
                  );
                })}
                {adminResources.length === 0 && (
                  <tr>
                    <td colSpan={7}>Каталог ресурсов пуст.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <section className="admin-panel" id="certificate-revocations">
          <div className="audit-heading">
            <div>
              <p className="eyebrow">Только для администратора</p>
              <h2>Отзыв клиентских сертификатов</h2>
            </div>
            <button
              className="secondary"
              type="button"
              onClick={refreshRevocations}
              disabled={isCertificateActionLoading}
            >
              Обновить
            </button>
          </div>

          <p className="admin-description">
            Окончательно отозванный сертификат восстановить нельзя. Временную
            приостановку можно отменить после возвращения сотрудника.
          </p>

          <form className="admin-form" onSubmit={issueCertificate}>
            <label>
              Пользователь
              <select
                value={certificateUsername}
                onChange={(event) => setCertificateUsername(event.target.value)}
                disabled={isCertificateActionLoading}
                required
              >
                <option value="">Выберите пользователя</option>
                {adminUsers.map((user) => (
                  <option key={user.username} value={user.username}>
                    {user.displayName} ({user.username})
                  </option>
                ))}
              </select>
            </label>
            <label>
              Срок действия, дней
              <input
                type="number"
                min={30}
                max={825}
                value={certificateValidityDays}
                onChange={(event) =>
                  setCertificateValidityDays(Number(event.target.value))
                }
                disabled={isCertificateActionLoading}
                required
              />
            </label>
            <label>
              Пароль файла PFX
              <input
                type="password"
                minLength={12}
                maxLength={128}
                autoComplete="new-password"
                value={certificatePfxPassword}
                onChange={(event) =>
                  setCertificatePfxPassword(event.target.value)
                }
                disabled={isCertificateActionLoading}
                required
              />
            </label>
            <label>
              Повторите пароль PFX
              <input
                type="password"
                minLength={12}
                maxLength={128}
                autoComplete="new-password"
                value={certificatePfxPasswordAgain}
                onChange={(event) =>
                  setCertificatePfxPasswordAgain(event.target.value)
                }
                disabled={isCertificateActionLoading}
                required
              />
            </label>
            <button
              className="secondary"
              type="submit"
              disabled={isCertificateActionLoading}
            >
              Выпустить новый сертификат
            </button>
          </form>

          {certificateError && (
            <p className="certificate-feedback error-text">
              {certificateError}
            </p>
          )}
          {certificateMessage && (
            <p className="certificate-feedback success-text">
              {certificateMessage}
            </p>
          )}

          <div className="audit-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Сертификат</th>
                  <th>Серийный номер</th>
                  <th>Статус</th>
                  <th>Действителен до</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {revocations.map((record) => (
                  <tr key={record.serialNumber}>
                    <td>{record.commonName ?? "—"}</td>
                    <td>
                      <code className="serial-number">
                        {record.serialNumber}
                      </code>
                    </td>
                    <td>
                      <span
                        className={`result-tag ${
                          record.status === "REVOKED" ||
                          record.status === "SUSPENDED" ||
                          record.status === "EXPIRED"
                            ? "result-DENY"
                            : "result-SUCCESS"
                        }`}
                      >
                        {record.status}
                      </span>
                    </td>
                    <td>{new Date(record.validTo).toLocaleString("ru-RU")}</td>
                    <td>
                      {record.status === "SUSPENDED" ? (
                        <button
                          className="secondary table-action"
                          type="button"
                          disabled={isCertificateActionLoading}
                          onClick={() =>
                            void restoreCertificate(record.serialNumber)
                          }
                        >
                          Восстановить
                        </button>
                      ) : record.status === "ACTIVE" ? (
                        <div className="table-action-group">
                          <button
                            className="secondary table-action"
                            type="button"
                            disabled={
                              isCertificateActionLoading ||
                              record.commonName === identity.username
                            }
                            onClick={() =>
                              void suspendCertificate(record.serialNumber)
                            }
                          >
                            Приостановить
                          </button>
                          <button
                            className="danger table-action"
                            type="button"
                            disabled={
                              isCertificateActionLoading ||
                              record.commonName === identity.username
                            }
                            onClick={() =>
                              void revokeCertificate(record.serialNumber)
                            }
                          >
                            Отозвать
                          </button>
                        </div>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
                {revocations.length === 0 && (
                  <tr>
                    <td colSpan={5}>Клиентские сертификаты не найдены.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {isAdminConsole && identity?.canManageSystem && (
        <section className="audit-panel" id="audit-log">
          <div className="audit-heading">
            <div>
              <p className="eyebrow">Только для администратора</p>
              <h2>Последние события аудита</h2>
            </div>
            <div className="audit-actions">
              <button
                className="secondary"
                type="button"
                onClick={() => void exportAudit()}
              >
                Экспорт CSV
              </button>
              <button
                className="secondary"
                type="button"
                onClick={() => void refreshAudit()}
              >
                Обновить
              </button>
            </div>
          </div>

          <form className="audit-filter-form" onSubmit={applyAuditFilters}>
            <label>
              Пользователь
              <input
                type="text"
                value={auditActorFilter}
                onChange={(event) => setAuditActorFilter(event.target.value)}
                maxLength={128}
                placeholder="ivanov"
              />
            </label>
            <label>
              Событие
              <select
                value={auditEventFilter}
                onChange={(event) => setAuditEventFilter(event.target.value)}
              >
                <option value="">Все</option>
                <option value="OPA_ALLOW">OPA_ALLOW</option>
                <option value="OPA_DENY">OPA_DENY</option>
                <option value="SESSION_OPENED">SESSION_OPENED</option>
                <option value="SESSION_CLOSED">SESSION_CLOSED</option>
                <option value="SESSION_EXPIRED">SESSION_EXPIRED</option>
                <option value="RESOURCE_CREATED">RESOURCE_CREATED</option>
                <option value="RESOURCE_UPDATED">RESOURCE_UPDATED</option>
                <option value="LDAP_USER_CREATED">LDAP_USER_CREATED</option>
                <option value="LDAP_USER_DELETED">LDAP_USER_DELETED</option>
                <option value="LDAP_USER_CREATE_FAILED">
                  LDAP_USER_CREATE_FAILED
                </option>
                <option value="LDAP_USER_DELETE_FAILED">
                  LDAP_USER_DELETE_FAILED
                </option>
                <option value="CLIENT_CERTIFICATE_REVOKED">
                  CLIENT_CERTIFICATE_REVOKED
                </option>
                <option value="CLIENT_CERTIFICATE_RESTORED">
                  CLIENT_CERTIFICATE_RESTORED
                </option>
                <option value="CREDENTIAL_ROTATION_STARTED">
                  CREDENTIAL_ROTATION_STARTED
                </option>
                <option value="CREDENTIAL_ROTATION_SUCCEEDED">
                  CREDENTIAL_ROTATION_SUCCEEDED
                </option>
                <option value="CREDENTIAL_ROTATION_FAILED">
                  CREDENTIAL_ROTATION_FAILED
                </option>
              </select>
            </label>
            <label>
              Результат
              <select
                value={auditResultFilter}
                onChange={(event) => setAuditResultFilter(event.target.value)}
              >
                <option value="">Все</option>
                <option value="SUCCESS">SUCCESS</option>
                <option value="ALLOW">ALLOW</option>
                <option value="DENY">DENY</option>
                <option value="ERROR">ERROR</option>
              </select>
            </label>
            <label>
              От
              <input
                type="datetime-local"
                value={auditFromFilter}
                onChange={(event) => setAuditFromFilter(event.target.value)}
              />
            </label>
            <label>
              До
              <input
                type="datetime-local"
                value={auditToFilter}
                onChange={(event) => setAuditToFilter(event.target.value)}
              />
            </label>
            <button type="submit">Применить</button>
          </form>

          {auditError && <p className="audit-error">{auditError}</p>}

          <div className="audit-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Время</th>
                  <th>Пользователь</th>
                  <th>Событие</th>
                  <th>Результат</th>
                  <th>Ресурс</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((log) => (
                  <tr key={log.id}>
                    <td>{new Date(log.createdAt).toLocaleString("ru-RU")}</td>
                    <td>{log.actorUsername}</td>
                    <td>{log.eventType}</td>
                    <td>
                      <span className={`result-tag result-${log.result}`}>
                        {log.result}
                      </span>
                    </td>
                    <td>{log.objectName ?? "—"}</td>
                  </tr>
                ))}
                {auditLogs.length === 0 && (
                  <tr>
                    <td colSpan={5}>Событий пока нет.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <div className="audit-pagination">
            <button
              className="secondary"
              type="button"
              disabled={auditOffset === 0}
              onClick={() =>
                void refreshAudit(Math.max(0, auditOffset - AUDIT_PAGE_SIZE))
              }
            >
              Назад
            </button>
            <span>
              Записи {auditOffset + 1}–
              {auditOffset + Math.max(auditLogs.length, 1)}
            </span>
            <button
              className="secondary"
              type="button"
              disabled={auditLogs.length < AUDIT_PAGE_SIZE}
              onClick={() => void refreshAudit(auditOffset + AUDIT_PAGE_SIZE)}
            >
              Далее
            </button>
          </div>
        </section>
      )}
    </main>
  );
}

export default App;
