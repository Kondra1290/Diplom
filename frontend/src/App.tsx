import { useEffect, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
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

interface ErrorResponse {
  correlationId?: string;
  message?: string | string[];
  reason?: string;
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
  reason: string;
  active: boolean;
  revokedAt: string;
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

function readErrorMessage(status: number, payload: ErrorResponse): string {
  if (status === 401) {
    return "Клиентский сертификат не предъявлен или не прошёл проверку.";
  }

  if (status === 403) {
    return "Политика OPA запретила доступ к выбранному ресурсу.";
  }

  if (status === 503) {
    return "Один из обязательных сервисов временно недоступен.";
  }

  if (Array.isArray(payload.message)) {
    return payload.message.join(" ");
  }

  return payload.message ?? `Backend вернул HTTP ${status}.`;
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
    throw new Error(readErrorMessage(response.status, payload));
  }
}

function App() {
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
  const [newResourceCode, setNewResourceCode] = useState("");
  const [newResourceName, setNewResourceName] = useState("");
  const [newResourceDescription, setNewResourceDescription] = useState("");
  const [newResourceVaultMount, setNewResourceVaultMount] = useState("secret");
  const [newResourceVaultPath, setNewResourceVaultPath] = useState("");
  const [newResourceConnectorType, setNewResourceConnectorType] =
    useState("http_basic");
  const [newResourceTargetUrl, setNewResourceTargetUrl] = useState("");
  const [newResourceSessionTtl, setNewResourceSessionTtl] = useState(300);
  const [certificatePem, setCertificatePem] = useState("");
  const [certificateFileName, setCertificateFileName] = useState("");
  const [revocationReason, setRevocationReason] = useState("");
  const [certificateInputKey, setCertificateInputKey] = useState(0);
  const [isCatalogLoading, setIsCatalogLoading] = useState(true);
  const [result, setResult] = useState<AccessAllowedResponse | null>(null);
  const [sessionSecondsRemaining, setSessionSecondsRemaining] = useState(0);
  const [sessionNotice, setSessionNotice] = useState<string>();
  const [correlationId, setCorrelationId] = useState<string>();
  const [error, setError] = useState<string>();
  const [isLoading, setIsLoading] = useState(false);
  const [isCertificateActionLoading, setIsCertificateActionLoading] =
    useState(false);
  const [isResourceActionLoading, setIsResourceActionLoading] = useState(false);

  useEffect(() => {
    let cancelled = false;

    async function loadContext() {
      try {
        const [availableResources, currentIdentity] = await Promise.all([
          getJson<ResourceSummary[]>("/resources"),
          getJson<CurrentIdentity>("/ldap/me"),
        ]);

        if (cancelled) {
          return;
        }

        setResources(availableResources);
        setIdentity(currentIdentity);

        if (availableResources.length > 0) {
          setResource(availableResources[0].code);
          setAction(availableResources[0].allowedAction);
        }

        if (currentIdentity.role === "admin") {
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
            >("/admin/client-certificates/revocations");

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
  }, []);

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
    if (identity?.role !== "admin") {
      return;
    }

    try {
      setRevocations(
        await getJson<CertificateRevocationSummary[]>(
          "/admin/client-certificates/revocations",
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
    if (identity?.role !== "admin") {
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

  async function refreshResourceCatalog(): Promise<void> {
    try {
      const availableResources = await getJson<ResourceSummary[]>("/resources");
      setResources(availableResources);

      if (
        availableResources.length > 0 &&
        !availableResources.some((item) => item.code === resource)
      ) {
        setResource(availableResources[0].code);
        setAction(availableResources[0].allowedAction);
      }
    } catch (refreshError: unknown) {
      setCatalogError(
        refreshError instanceof Error
          ? refreshError.message
          : "Не удалось обновить каталог ресурсов.",
      );
    }
  }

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

  async function selectCertificate(
    event: ChangeEvent<HTMLInputElement>,
  ): Promise<void> {
    const file = event.target.files?.[0];

    setCertificateMessage(undefined);
    setCertificateError(undefined);

    if (!file) {
      setCertificatePem("");
      setCertificateFileName("");
      return;
    }

    const pem = await file.text();

    if (!pem.includes("-----BEGIN CERTIFICATE-----")) {
      setCertificatePem("");
      setCertificateFileName("");
      setCertificateError(
        "Выберите публичный PEM-сертификат с расширением .pem, .crt или .cer.",
      );
      return;
    }

    setCertificatePem(pem);
    setCertificateFileName(file.name);
  }

  async function revokeCertificate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setIsCertificateActionLoading(true);
    setCertificateError(undefined);
    setCertificateMessage(undefined);

    try {
      const result = await postJson<CertificateRevocationSummary>(
        "/admin/client-certificates/revoke",
        {
          certificatePem,
          reason: revocationReason,
        },
      );

      setCertificateMessage(
        `Сертификат ${result.commonName ?? result.serialNumber} отозван.`,
      );
      setCertificatePem("");
      setCertificateFileName("");
      setRevocationReason("");
      setCertificateInputKey((value) => value + 1);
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
    setIsLoading(true);
    setResult(null);
    setSessionSecondsRemaining(0);
    setSessionNotice(undefined);
    setCorrelationId(undefined);
    setError(undefined);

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
    setResult(null);
    setSessionSecondsRemaining(0);
    setSessionNotice(undefined);
  }

  function openResource(): void {
    if (!result) {
      return;
    }

    window.open(`${API_URL}${result.session.launchUrl}`, "_blank", "noopener");
  }

  async function closeSession(): Promise<void> {
    if (!result) {
      return;
    }

    try {
      await deleteRequest(
        `/access/sessions/${encodeURIComponent(result.session.sessionId)}`,
      );
      setResult(null);
      setSessionSecondsRemaining(0);
      setSessionNotice(
        "Сессия доступа завершена. Учётные данные удалены из памяти backend.",
      );
      await refreshAudit();
    } catch (closeError: unknown) {
      setError(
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
          <h1>Доступ к защищённым ресурсам</h1>
        </div>
        <div className="identity-status">
          <span className="certificate-status">mTLS</span>
          {identity && (
            <span className="identity-name">
              {identity.displayName} · {identity.role}
            </span>
          )}
        </div>
      </header>

      <section className="flow" aria-label="Порядок обработки запроса">
        <span>Сертификат</span>
        <i aria-hidden="true">→</i>
        <span>LDAP</span>
        <i aria-hidden="true">→</i>
        <span>OPA</span>
        <i aria-hidden="true">→</i>
        <span>Vault</span>
        <i aria-hidden="true">→</i>
        <span>PostgreSQL</span>
      </section>

      <div className="content-grid">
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

            {resource && (
              <p className="resource-description">
                {resources.find((item) => item.code === resource)
                  ?.description ?? resource}
              </p>
            )}

            <button
              type="submit"
              disabled={isLoading || isCatalogLoading || !resource}
            >
              {isLoading ? "Открываем сессию…" : "Получить доступ"}
            </button>
          </form>

          <p className="hint">
            Имя пользователя определяется из CN клиентского сертификата. Логин и
            пароль вводить не требуется.
          </p>
        </section>

        <section className="panel result-panel" aria-live="polite">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Результат</p>
              <h2>Решение системы</h2>
            </div>
            <span className="step">02</span>
          </div>

          {!result && !error && !sessionNotice && (
            <div className="empty-state">
              <div className="empty-icon" aria-hidden="true">
                ◇
              </div>
              <p>Результат появится после проверки LDAP и политики OPA.</p>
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
                <p>
                  Backend выполнил вход в ресурс. Логин и пароль не передавались
                  в браузер. До завершения сессии: {sessionSecondsRemaining}{" "}
                  сек.
                </p>
              </div>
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
      </div>

      {identity?.role === "admin" && (
        <section className="admin-panel">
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

      {identity?.role === "admin" && (
        <section className="admin-panel">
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
            Загрузите только публичный PEM-сертификат. PFX и закрытый ключ
            загружать нельзя. Изменение записывается в PostgreSQL и журнал
            аудита.
          </p>

          <form className="revocation-form" onSubmit={revokeCertificate}>
            <label>
              Публичный сертификат
              <input
                key={certificateInputKey}
                type="file"
                accept=".pem,.crt,.cer,application/x-pem-file"
                onChange={selectCertificate}
                required
              />
              {certificateFileName && (
                <span className="selected-file">{certificateFileName}</span>
              )}
            </label>
            <label>
              Причина отзыва
              <input
                type="text"
                value={revocationReason}
                onChange={(event) => setRevocationReason(event.target.value)}
                minLength={3}
                maxLength={500}
                placeholder="Например: компрометация закрытого ключа"
                required
              />
            </label>
            <button
              className="danger"
              type="submit"
              disabled={
                isCertificateActionLoading ||
                !certificatePem ||
                revocationReason.trim().length < 3
              }
            >
              {isCertificateActionLoading
                ? "Выполняется…"
                : "Отозвать сертификат"}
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
                  <th>Причина</th>
                  <th>Дата отзыва</th>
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
                          record.active ? "result-DENY" : "result-SUCCESS"
                        }`}
                      >
                        {record.active ? "REVOKED" : "RESTORED"}
                      </span>
                    </td>
                    <td>{record.reason}</td>
                    <td>
                      {new Date(record.revokedAt).toLocaleString("ru-RU")}
                    </td>
                    <td>
                      {record.active ? (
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
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
                {revocations.length === 0 && (
                  <tr>
                    <td colSpan={6}>История отзыва пока отсутствует.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {identity?.role === "admin" && (
        <section className="audit-panel">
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

      <footer>
        Значения секретов хранятся в Vault и не передаются пользователю.
        PostgreSQL содержит каталог ресурсов, заявки доступа, журнал событий и
        служебные метаданные.
      </footer>
    </main>
  );
}

export default App;
