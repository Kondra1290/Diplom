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
  status: "ACTIVE" | "REVOKED" | "EXPIRED" | "NOT_YET_VALID";
  validFrom: string;
  validTo: string;
  revokedAt: string | null;
  restoredAt: string | null;
}

interface ResourceAdministrationSummary {
  code: string;
  name: string;
  description: string | null;
  vaultMount: string;
  vaultPath: string;
  allowedAction: string;
  connectorType: string;
  targetUrl: string | null;
  sessionTtlSeconds: number;
  active: boolean;
  createdAt: string;
  updatedAt: string;
}

interface LdapUserAdministrationSummary {
  username: string;
  displayName: string;
  surname: string;
  groups: string[];
  role: "admin" | "user";
  canManageSystem: boolean;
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
  const [resourceAdminError, setResourceAdminError] = useState<string>();
  const [resourceAdminMessage, setResourceAdminMessage] = useState<string>();
  const [userAdminError, setUserAdminError] = useState<string>();
  const [userAdminMessage, setUserAdminMessage] = useState<string>();
  const [newUsername, setNewUsername] = useState("");
  const [newUserDisplayName, setNewUserDisplayName] = useState("");
  const [newUserSurname, setNewUserSurname] = useState("");
  const [newUserEmployee, setNewUserEmployee] = useState(true);
  const [newUserGrafana, setNewUserGrafana] = useState(false);
  const [newUserAdministrator, setNewUserAdministrator] = useState(false);
  const [newResourceCode, setNewResourceCode] = useState("");
  const [newResourceName, setNewResourceName] = useState("");
  const [newResourceDescription, setNewResourceDescription] = useState("");
  const [newResourceVaultMount, setNewResourceVaultMount] = useState("secret");
  const [newResourceVaultPath, setNewResourceVaultPath] = useState("");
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
  const [isUserActionLoading, setIsUserActionLoading] = useState(false);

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
          const activeSessions = await getJson<ActiveAccessSessionResponse[]>(
            "/access/sessions",
          );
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
              (resourceItem) =>
                resourceItem.code === restoredSession.resource,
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
            const catalog =
              await getJson<ResourceAdministrationSummary[]>(
                "/admin/resources",
              );

            if (!cancelled) {
              setAdminResources(catalog);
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
      setAdminResources(
        await getJson<ResourceAdministrationSummary[]>("/admin/resources"),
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
          displayName: newUserDisplayName,
          surname: newUserSurname,
          employee: newUserEmployee,
          grafanaUser: newUserGrafana,
          administrator: newUserAdministrator,
        },
      );

      setUserAdminMessage(
        `Пользователь ${created.username} создан. Теперь выпустите клиентский сертификат с CN=${created.username}.`,
      );
      setNewUsername("");
      setNewUserDisplayName("");
      setNewUserSurname("");
      setNewUserEmployee(true);
      setNewUserGrafana(false);
      setNewUserAdministrator(false);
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
          vaultMount: newResourceVaultMount,
          vaultPath: newResourceVaultPath,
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
      setNewResourceVaultPath("");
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

  async function revokeCertificate(serialNumber: string) {
    if (!window.confirm("Отозвать выбранный клиентский сертификат?")) {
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
      setSessionNotice(
        "Сессия доступа завершена.",
      );
      await refreshAudit();
    } catch (closeError: unknown) {
      if (closeError instanceof HttpRequestError && closeError.status === 404) {
        setResult(null);
        setSessionSecondsRemaining(0);
        setError(undefined);
        setSessionActionError(undefined);
        setSessionNotice(
          "Сессия уже завершена.",
        );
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
    <main className="shell">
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
            <a href="#ldap-users">Пользователи LDAP</a>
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
              <h2>Пользователи LDAP</h2>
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
            <label>
              Имя пользователя
              <input
                type="text"
                value={newUsername}
                onChange={(event) => setNewUsername(event.target.value)}
                pattern="[a-z][a-z0-9._-]{2,63}"
                minLength={3}
                maxLength={64}
                placeholder="sidorov"
                required
              />
            </label>
            <label>
              Отображаемое имя
              <input
                type="text"
                value={newUserDisplayName}
                onChange={(event) => setNewUserDisplayName(event.target.value)}
                minLength={2}
                maxLength={255}
                placeholder="Semen Sidorov"
                required
              />
            </label>
            <label>
              Фамилия
              <input
                type="text"
                value={newUserSurname}
                onChange={(event) => setNewUserSurname(event.target.value)}
                minLength={1}
                maxLength={128}
                placeholder="Sidorov"
                required
              />
            </label>
            <div className="user-group-options">
              <label className="checkbox-field">
                <input
                  type="checkbox"
                  checked={newUserEmployee}
                  onChange={(event) => setNewUserEmployee(event.target.checked)}
                />
                employees
              </label>
              <label className="checkbox-field">
                <input
                  type="checkbox"
                  checked={newUserGrafana}
                  onChange={(event) => setNewUserGrafana(event.target.checked)}
                />
                grafana-users
              </label>
              <label className="checkbox-field">
                <input
                  type="checkbox"
                  checked={newUserAdministrator}
                  onChange={(event) =>
                    setNewUserAdministrator(event.target.checked)
                  }
                />
                Привилегированный пользователь ресурсов
                (privileged-resource-users)
              </label>
            </div>
            <button
              type="submit"
              disabled={
                isUserActionLoading ||
                !newUsername ||
                !newUserDisplayName ||
                !newUserSurname
              }
            >
              {isUserActionLoading ? "Выполняется…" : "Добавить пользователя"}
            </button>
          </form>

          {userAdminError && (
            <p className="certificate-feedback error-text">{userAdminError}</p>
          )}
          {userAdminMessage && (
            <p className="certificate-feedback success-text">
              {userAdminMessage}
            </p>
          )}

          <div className="audit-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Пользователь</th>
                  <th>Имя</th>
                  <th>Роль</th>
                  <th>Группы</th>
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
                    <td>{user.groups.join(", ") || "—"}</td>
                    <td>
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
                    </td>
                  </tr>
                ))}
                {adminUsers.length === 0 && (
                  <tr>
                    <td colSpan={5}>Пользователи LDAP не найдены.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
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
            Здесь хранятся только метаданные ресурса, адрес целевого ПО и
            служебный путь Vault. Значения секретов остаются исключительно в
            Vault и используются backend только внутри короткоживущей сессии.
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
              Vault mount
              <input
                type="text"
                value={newResourceVaultMount}
                onChange={(event) =>
                  setNewResourceVaultMount(event.target.value)
                }
                pattern="[A-Za-z0-9_-]+"
                maxLength={128}
                required
              />
            </label>
            <label>
              Vault path
              <input
                type="text"
                value={newResourceVaultPath}
                onChange={(event) =>
                  setNewResourceVaultPath(event.target.value)
                }
                maxLength={512}
                placeholder="reports"
                required
              />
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
                !newResourceVaultMount ||
                !newResourceVaultPath ||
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
                  <th>Путь Vault</th>
                  <th>Целевой URL</th>
                  <th>Статус</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {adminResources.map((item) => (
                  <tr key={item.code}>
                    <td>
                      <code className="serial-number">{item.code}</code>
                    </td>
                    <td>{item.name}</td>
                    <td>
                      <code className="serial-number">
                        {item.vaultMount}/{item.vaultPath}
                      </code>
                    </td>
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
                      <button
                        className="secondary table-action"
                        type="button"
                        disabled={isResourceActionLoading}
                        onClick={() =>
                          void setResourceActive(item.code, !item.active)
                        }
                      >
                        {item.active ? "Отключить" : "Включить"}
                      </button>
                    </td>
                  </tr>
                ))}
                {adminResources.length === 0 && (
                  <tr>
                    <td colSpan={6}>Каталог ресурсов пуст.</td>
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
            Backend автоматически определяет выпущенные клиентские сертификаты,
            их владельцев и срок действия. Выбор файла и ввод причины не
            требуются. Отзыв немедленно блокирует только выбранный сертификат.
          </p>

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
                      {record.status === "REVOKED" ? (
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
