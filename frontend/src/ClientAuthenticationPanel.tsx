import { useCallback, useState } from "react";
import type { ReactNode } from "react";

import { TokenEnrollmentPanels } from "./TokenEnrollmentPanels";
import { csrfFetch, requestJson } from "./api";
import { ScrollableTable, TablePagination } from "./TablePagination";
import { usePaginatedRows } from "./useTablePagination";
import { useVisibilityPolling } from "./useVisibilityPolling";
import type {
  ClientAuthenticationAdministrationMode,
  LdapUserAdministrationSummary,
} from "./app-model";

interface ClientAuthenticationPanelProps {
  apiUrl: string;
  currentUsername: string;
  users: LdapUserAdministrationSummary[];
  usersError?: string;
  refreshUsers: () => Promise<void>;
  mode: ClientAuthenticationAdministrationMode;
  setMode: (mode: ClientAuthenticationAdministrationMode) => void;
  isLoading: boolean;
  error?: string;
  message?: string;
  restoreCertificate: (serialNumber: string) => Promise<void>;
  suspendCertificate: (serialNumber: string) => Promise<void>;
  revokeCertificate: (serialNumber: string) => Promise<void>;
}

interface ClientAuthenticationBinding {
  id: string;
  kind: "TOKEN" | "CERTIFICATE";
  username: string | null;
  serialNumber: string;
  boundAt: string | null;
  endsAt: string | null;
  lastSuspendedAt: string | null;
  lastRestoredAt: string | null;
  status: "PENDING" | "VALID" | "SUSPENDED" | "REVOKED";
  userExists: boolean;
}

interface HardwareTokenActionRequest {
  id: string;
  tokenId: string;
  action: "SUSPEND" | "RESTORE" | "REVOKE";
  status: "PENDING" | "APPROVED" | "REJECTED" | "CANCELLED";
  requestedBy: string;
  requestedAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
}

interface ClientCertificateActionRequest {
  id: string;
  certificateSerial: string;
  ownerUsername: string;
  action: "SUSPEND" | "RESTORE" | "REVOKE";
  status: "PENDING" | "APPROVED" | "REJECTED" | "CANCELLED";
  requestedBy: string;
  requestedAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
}

interface TrustedDeviceSummary {
  id: string;
  name: string;
  platform: string;
  assuranceLevel: string;
  status: string;
}

interface SoftwareCertificateEnrollmentSummary {
  id: string;
  username: string;
  trustedDeviceId: string;
  trustedDeviceName: string;
  trustedDevicePlatform: "WINDOWS" | "LINUX";
  status:
    | "PENDING_APPROVAL"
    | "APPROVED"
    | "REJECTED"
    | "CANCELLED"
    | "READY"
    | "CLAIMED"
    | "CERTIFICATE_ISSUED"
    | "COMPLETED"
    | "FAILED"
    | "EXPIRED";
  requestedAt: string;
  requestedBy: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
  expiresAt: string;
  certificateSerial: string | null;
  keyProtection: "WINDOWS_TPM" | "LINUX_TPM2" | null;
  keyAttestationLevel: "TPM_DECLARED" | "TPM_ATTESTED" | null;
  failureMessage: string | null;
}

const BINDING_STATUS_LABELS: Record<
  ClientAuthenticationBinding["status"],
  string
> = {
  PENDING: "Ожидает первого входа",
  VALID: "Действителен",
  SUSPENDED: "Приостановлен",
  REVOKED: "Отозван",
};

const SOFTWARE_ENROLLMENT_STATUS_LABELS: Record<
  SoftwareCertificateEnrollmentSummary["status"],
  string
> = {
  PENDING_APPROVAL: "Ожидает согласования",
  APPROVED: "Согласована — установщик доступен",
  REJECTED: "Отклонена",
  CANCELLED: "Отменена",
  READY: "Файл готов",
  CLAIMED: "Установка начата",
  CERTIFICATE_ISSUED: "Сертификат выпущен",
  COMPLETED: "Установлен",
  FAILED: "Ошибка",
  EXPIRED: "Срок истёк",
};

const AUTHENTICATION_ACTION_LABELS: Record<
  ClientCertificateActionRequest["action"],
  string
> = {
  SUSPEND: "Приостановление",
  RESTORE: "Восстановление",
  REVOKE: "Отзыв",
};

function formatBindingDate(value: string | null): string {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "-";
  const pad = (part: number) => String(part).padStart(2, "0");
  return `${pad(date.getDate())}.${pad(date.getMonth() + 1)}.${date.getFullYear()} ${pad(date.getHours())}.${pad(date.getMinutes())}.${pad(date.getSeconds())}`;
}

function AuthenticationBindingsTable({
  title,
  rows,
  error,
  onRefresh,
  renderAction,
}: {
  title: string;
  rows: ClientAuthenticationBinding[];
  error?: string;
  onRefresh: () => void;
  renderAction?: (binding: ClientAuthenticationBinding) => ReactNode;
}) {
  const pages = usePaginatedRows(rows);

  return (
    <div className="client-authentication-mode-content">
      <div className="audit-heading">
        <div>
          <h2>{title}</h2>
        </div>
        <button className="secondary" type="button" onClick={onRefresh}>
          Обновить
        </button>
      </div>

      {error && <p className="certificate-feedback error-text">{error}</p>}

      <ScrollableTable
        ariaLabel={title}
        resetKey={`${pages.currentPage}:${rows.length}`}
      >
        <table>
          <thead>
            <tr>
              <th>Тип</th>
              <th>Пользователь</th>
              <th>Когда привязан</th>
              <th>Дата прекращения действия</th>
              <th>Последняя приостановка</th>
              <th>Последнее возобновление</th>
              <th>Статус</th>
              {renderAction && <th>Действие</th>}
            </tr>
          </thead>
          <tbody>
            {pages.pageRows.map((binding) => (
              <tr key={binding.id}>
                <td>
                  {binding.kind === "TOKEN" ? "Токен" : "Сертификат"}
                  <small>
                    Серийный номер: <code>{binding.serialNumber}</code>
                  </small>
                </td>
                <td>
                  <code
                    className={
                      binding.userExists ? undefined : "missing-directory-user"
                    }
                    title={
                      binding.userExists
                        ? undefined
                        : "Пользователь отсутствует в OpenLDAP"
                    }
                  >
                    {binding.username ?? "-"}
                  </code>
                </td>
                <td>{formatBindingDate(binding.boundAt)}</td>
                <td>{formatBindingDate(binding.endsAt)}</td>
                <td>{formatBindingDate(binding.lastSuspendedAt)}</td>
                <td>{formatBindingDate(binding.lastRestoredAt)}</td>
                <td>
                  <span
                    className={`approval-status approval-status-${binding.status.toLowerCase()}`}
                  >
                    {BINDING_STATUS_LABELS[binding.status]}
                  </span>
                </td>
                {renderAction && <td>{renderAction(binding)}</td>}
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={renderAction ? 8 : 7}>Записи не найдены.</td>
              </tr>
            )}
          </tbody>
        </table>
      </ScrollableTable>
      <TablePagination
        ariaLabel={`Страницы: ${title}`}
        currentPage={pages.currentPage}
        pageCount={pages.pageCount}
        onPageChange={pages.setPage}
      />
    </div>
  );
}

export function ClientAuthenticationPanel({
  apiUrl: API_URL,
  currentUsername,
  users: adminUsers,
  usersError,
  refreshUsers,
  mode: clientAuthenticationAdministrationMode,
  setMode: setClientAuthenticationAdministrationMode,
  isLoading: isCertificateActionLoading,
  error: certificateError,
  message: certificateMessage,
  restoreCertificate,
  suspendCertificate,
  revokeCertificate,
}: ClientAuthenticationPanelProps) {
  const [currentBindings, setCurrentBindings] = useState<
    ClientAuthenticationBinding[]
  >([]);
  const [bindings, setBindings] = useState<ClientAuthenticationBinding[]>([]);
  const [bindingsError, setBindingsError] = useState<string>();
  const [certificateActions, setCertificateActions] = useState<
    ClientCertificateActionRequest[]
  >([]);
  const [tokenActions, setTokenActions] = useState<
    HardwareTokenActionRequest[]
  >([]);
  const [certificateActionRequestError, setCertificateActionRequestError] =
    useState<string>();
  const [certificateActionRequestMessage, setCertificateActionRequestMessage] =
    useState<string>();
  const [certificateActionRequestLoading, setCertificateActionRequestLoading] =
    useState(false);
  const [tokenActionRequestLoading, setTokenActionRequestLoading] =
    useState(false);
  const [trustedDevices, setTrustedDevices] = useState<TrustedDeviceSummary[]>(
    [],
  );
  const [softwareEnrollments, setSoftwareEnrollments] = useState<
    SoftwareCertificateEnrollmentSummary[]
  >([]);
  const [automatedUsername, setAutomatedUsername] = useState("");
  const [automatedDeviceId, setAutomatedDeviceId] = useState("");
  const [automatedValidityDays, setAutomatedValidityDays] = useState(365);
  const [automatedLoading, setAutomatedLoading] = useState(false);
  const [automatedMessage, setAutomatedMessage] = useState<string>();
  const [automatedError, setAutomatedError] = useState<string>();
  const softwareEnrollmentPages = usePaginatedRows(softwareEnrollments);
  const certificateActionPages = usePaginatedRows(certificateActions);

  const refreshBindings = useCallback(
    async (quiet = false) => {
      try {
        const [current, history] = await Promise.all([
          requestJson<ClientAuthenticationBinding[]>(
            API_URL,
            "/admin/demo-client-certificates/bindings/current",
          ),
          requestJson<ClientAuthenticationBinding[]>(
            API_URL,
            "/admin/demo-client-certificates/bindings",
          ),
        ]);
        setCurrentBindings(current);
        setBindings(history);
        setBindingsError(undefined);
      } catch (caught) {
        if (!quiet) {
          setBindingsError(
            caught instanceof Error
              ? caught.message
              : "Не удалось загрузить привязки сертификатов и токенов",
          );
        }
      }
    },
    [API_URL],
  );

  useVisibilityPolling(() => refreshBindings(true), 10_000, true, true);

  const refreshCertificateActions = useCallback(
    async (quiet = false) => {
      try {
        const [certificateRequests, tokenRequests] = await Promise.all([
          requestJson<ClientCertificateActionRequest[]>(
            API_URL,
            "/admin/demo-client-certificates/action-requests",
          ),
          requestJson<HardwareTokenActionRequest[]>(
            API_URL,
            "/admin/token-enrollments/token-actions",
          ),
        ]);
        setCertificateActions(certificateRequests);
        setTokenActions(tokenRequests);
        if (!quiet) setCertificateActionRequestError(undefined);
      } catch (caught) {
        if (!quiet) {
          setCertificateActionRequestError(
            caught instanceof Error
              ? caught.message
              : "Не удалось загрузить заявки на изменение сертификатов",
          );
        }
      }
    },
    [API_URL],
  );

  useVisibilityPolling(
    () => refreshCertificateActions(true),
    5_000,
    true,
    true,
  );

  async function cancelCertificateAction(item: ClientCertificateActionRequest) {
    setCertificateActionRequestLoading(true);
    setCertificateActionRequestError(undefined);
    setCertificateActionRequestMessage(undefined);
    try {
      await requestJson(
        API_URL,
        `/admin/demo-client-certificates/action-requests/${encodeURIComponent(item.id)}/cancel`,
        { method: "POST", body: JSON.stringify({}) },
      );
      setCertificateActionRequestMessage("Заявка отменена");
      await refreshCertificateActions(true);
    } catch (caught) {
      setCertificateActionRequestError(
        caught instanceof Error ? caught.message : "Заявка не отменена",
      );
    } finally {
      setCertificateActionRequestLoading(false);
    }
  }

  function tokenIdFromBinding(binding: ClientAuthenticationBinding): string {
    return binding.id.replace(/^token:/, "");
  }

  async function requestTokenAction(
    binding: ClientAuthenticationBinding,
    action: "SUSPEND" | "RESTORE" | "REVOKE",
  ) {
    if (
      action === "REVOKE" &&
      !window.confirm(
        "Отправить согласующему заявку на окончательный отзыв токена?",
      )
    ) {
      return;
    }
    setTokenActionRequestLoading(true);
    setCertificateActionRequestError(undefined);
    setCertificateActionRequestMessage(undefined);
    try {
      await requestJson(
        API_URL,
        `/admin/token-enrollments/tokens/${encodeURIComponent(tokenIdFromBinding(binding))}/${action.toLowerCase()}`,
        { method: "POST", body: JSON.stringify({}) },
      );
      setCertificateActionRequestMessage(
        action === "SUSPEND"
          ? "Заявка на приостановление токена отправлена согласующему"
          : action === "RESTORE"
            ? "Заявка на восстановление токена отправлена согласующему"
            : "Заявка на отзыв токена отправлена согласующему",
      );
      await Promise.all([
        refreshCertificateActions(true),
        refreshBindings(true),
      ]);
    } catch (caught) {
      setCertificateActionRequestError(
        caught instanceof Error ? caught.message : "Заявка не создана",
      );
    } finally {
      setTokenActionRequestLoading(false);
    }
  }

  async function cancelTokenAction(item: HardwareTokenActionRequest) {
    setTokenActionRequestLoading(true);
    setCertificateActionRequestError(undefined);
    setCertificateActionRequestMessage(undefined);
    try {
      await requestJson(
        API_URL,
        `/admin/token-enrollments/token-actions/${encodeURIComponent(item.id)}/cancel`,
        { method: "POST", body: JSON.stringify({}) },
      );
      setCertificateActionRequestMessage("Заявка изменения токена отменена");
      await refreshCertificateActions(true);
    } catch (caught) {
      setCertificateActionRequestError(
        caught instanceof Error ? caught.message : "Заявка не отменена",
      );
    } finally {
      setTokenActionRequestLoading(false);
    }
  }

  async function requestCertificateAction(
    binding: ClientAuthenticationBinding,
    action: "SUSPEND" | "RESTORE" | "REVOKE",
  ) {
    if (action === "SUSPEND") {
      await suspendCertificate(binding.serialNumber);
    } else if (action === "RESTORE") {
      await restoreCertificate(binding.serialNumber);
    } else {
      await revokeCertificate(binding.serialNumber);
    }
    await Promise.all([refreshCertificateActions(true), refreshBindings(true)]);
  }

  function renderCurrentBindingAction(binding: ClientAuthenticationBinding) {
    const isOwnBinding =
      binding.username?.trim().toLowerCase() ===
      currentUsername.trim().toLowerCase();
    const pendingAction =
      binding.kind === "CERTIFICATE"
        ? certificateActions.find(
            (item) =>
              item.certificateSerial === binding.serialNumber &&
              item.status === "PENDING",
          )
        : tokenActions.find(
            (item) =>
              item.tokenId === tokenIdFromBinding(binding) &&
              item.status === "PENDING",
          );
    const loading =
      isCertificateActionLoading ||
      certificateActionRequestLoading ||
      tokenActionRequestLoading;

    if (pendingAction) {
      const canCancel =
        pendingAction.requestedBy.trim().toLowerCase() ===
        currentUsername.trim().toLowerCase();
      return canCancel ? (
        <button
          className="secondary table-action"
          type="button"
          disabled={loading}
          onClick={() =>
            binding.kind === "CERTIFICATE"
              ? void cancelCertificateAction(
                  pendingAction as ClientCertificateActionRequest,
                )
              : void cancelTokenAction(
                  pendingAction as HardwareTokenActionRequest,
                )
          }
        >
          Отменить заявку на{" "}
          {AUTHENTICATION_ACTION_LABELS[pendingAction.action].toLowerCase()}
        </button>
      ) : (
        <span>Ожидается решение согласующего</span>
      );
    }

    if (isOwnBinding) {
      return <small>Управление текущим средством входа запрещено</small>;
    }

    if (binding.status === "SUSPENDED") {
      return (
        <button
          className="secondary table-action"
          type="button"
          disabled={loading}
          onClick={() =>
            binding.kind === "CERTIFICATE"
              ? void requestCertificateAction(binding, "RESTORE")
              : void requestTokenAction(binding, "RESTORE")
          }
        >
          Запросить восстановление
        </button>
      );
    }

    return (
      <div className="table-action-group">
        <button
          className="secondary table-action"
          type="button"
          disabled={loading}
          onClick={() =>
            binding.kind === "CERTIFICATE"
              ? void requestCertificateAction(binding, "SUSPEND")
              : void requestTokenAction(binding, "SUSPEND")
          }
        >
          Запросить приостановление
        </button>
        <button
          className="danger table-action"
          type="button"
          disabled={loading}
          onClick={() =>
            binding.kind === "CERTIFICATE"
              ? void requestCertificateAction(binding, "REVOKE")
              : void requestTokenAction(binding, "REVOKE")
          }
        >
          Запросить отзыв
        </button>
      </div>
    );
  }

  const refreshAutomatedEnrollment = useCallback(
    async (quiet = false) => {
      try {
        const [devices, enrollments] = await Promise.all([
          requestJson<TrustedDeviceSummary[]>(
            API_URL,
            "/admin/trusted-devices",
          ),
          requestJson<SoftwareCertificateEnrollmentSummary[]>(
            API_URL,
            "/admin/software-certificate-enrollments",
          ),
        ]);
        setTrustedDevices(
          devices.filter(
            (device) =>
              device.status === "ACTIVE" &&
              ["WINDOWS", "LINUX"].includes(device.platform) &&
              ["TPM_DECLARED", "TPM_ATTESTED"].includes(device.assuranceLevel),
          ),
        );
        setSoftwareEnrollments(enrollments);
        if (!quiet) setAutomatedError(undefined);
      } catch (caught) {
        if (!quiet) {
          setAutomatedError(
            caught instanceof Error
              ? caught.message
              : "Не удалось загрузить автоматизированные установки",
          );
        }
      }
    },
    [API_URL],
  );

  useVisibilityPolling(
    () => refreshAutomatedEnrollment(true),
    10_000,
    clientAuthenticationAdministrationMode === "SOFTWARE_DEMO",
    true,
  );

  async function requestAutomatedCertificateEnrollment() {
    setAutomatedLoading(true);
    setAutomatedError(undefined);
    setAutomatedMessage(undefined);
    try {
      await requestJson(API_URL, "/admin/software-certificate-enrollments", {
        method: "POST",
        body: JSON.stringify({
          username: automatedUsername,
          trustedDeviceId: automatedDeviceId,
          validityDays: automatedValidityDays,
        }),
      });
      setAutomatedMessage(
        "Заявка создана и отправлена отдельному согласующему. Скачать установщик можно только после одобрения.",
      );
      await refreshAutomatedEnrollment(true);
    } catch (caught) {
      setAutomatedError(
        caught instanceof Error
          ? caught.message
          : "Не удалось создать заявку на выпуск сертификата",
      );
    } finally {
      setAutomatedLoading(false);
    }
  }

  async function cancelAutomatedCertificateEnrollment(
    enrollment: SoftwareCertificateEnrollmentSummary,
  ) {
    setAutomatedLoading(true);
    setAutomatedError(undefined);
    setAutomatedMessage(undefined);
    try {
      await requestJson(
        API_URL,
        `/admin/software-certificate-enrollments/${encodeURIComponent(enrollment.id)}/cancel`,
        { method: "POST", body: JSON.stringify({}) },
      );
      setAutomatedMessage(
        `Заявка на выпуск сертификата для ${enrollment.username} отменена.`,
      );
      await refreshAutomatedEnrollment(true);
    } catch (caught) {
      setAutomatedError(
        caught instanceof Error ? caught.message : "Заявка не отменена",
      );
    } finally {
      setAutomatedLoading(false);
    }
  }

  async function downloadAutomatedCertificateInstaller(
    enrollment: SoftwareCertificateEnrollmentSummary,
  ) {
    setAutomatedLoading(true);
    setAutomatedError(undefined);
    setAutomatedMessage(undefined);
    try {
      const response = await csrfFetch(
        `${API_URL}/admin/software-certificate-enrollments/${encodeURIComponent(enrollment.id)}/download-script`,
        {
          method: "POST",
          credentials: "include",
          cache: "no-store",
        },
      );
      if (!response.ok) {
        const text = await response.text();
        let payload: { message?: string | string[] } = {};
        try {
          payload = JSON.parse(text) as { message?: string | string[] };
        } catch {
          if (text.trim()) payload = { message: text.trim() };
        }
        throw new Error(
          Array.isArray(payload.message)
            ? payload.message.join("; ")
            : payload.message || `HTTP ${response.status}`,
        );
      }
      const checksum = response.headers.get("X-Package-SHA256") ?? "";
      const installerPlatform =
        response.headers.get("X-Installer-Platform") ??
        enrollment.trustedDevicePlatform;
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `Установка-сертификата-${enrollment.username}.${installerPlatform === "LINUX" ? "sh" : "cmd"}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setAutomatedMessage(
        `Автономный одноразовый TPM-установщик для ${installerPlatform === "LINUX" ? "Linux" : "Windows"} скачан. SHA-256: ${checksum || "вычислите контрольную сумму перед передачей"}. Передайте файл на выбранное рабочее место по защищённому каналу и сверьте SHA-256. Закрытый ключ будет создан внутри TPM и не будет передан серверу.`,
      );
      await refreshAutomatedEnrollment(true);
    } catch (caught) {
      setAutomatedError(
        caught instanceof Error
          ? caught.message
          : "Не удалось подготовить файл установки",
      );
    } finally {
      setAutomatedLoading(false);
    }
  }

  return (
    <section className="admin-panel" id="client-authentication-administration">
      <div className="client-authentication-selector">
        <div>
          <h2>Управление клиентской аутентификацией</h2>
        </div>
        <label className="client-authentication-mode-select">
          Режим управления
          <select
            value={clientAuthenticationAdministrationMode}
            onChange={(event) =>
              setClientAuthenticationAdministrationMode(
                event.target.value as ClientAuthenticationAdministrationMode,
              )
            }
          >
            <option value="HARDWARE_TOKEN">Аппаратные токены</option>
            <option value="SOFTWARE_DEMO">Программные сертификаты</option>
          </select>
        </label>
      </div>

      {usersError ? (
        <div className="certificate-feedback error-text">
          <p>Не удалось загрузить список пользователей: {usersError}</p>
          <button
            className="secondary"
            type="button"
            onClick={() => void refreshUsers()}
          >
            Повторить загрузку пользователей
          </button>
        </div>
      ) : adminUsers.length === 0 ? (
        <div className="certificate-feedback">
          <p>Список пользователей пуст или ещё не загружен.</p>
          <button
            className="secondary"
            type="button"
            onClick={() => void refreshUsers()}
          >
            Загрузить пользователей
          </button>
        </div>
      ) : null}

      {clientAuthenticationAdministrationMode === "HARDWARE_TOKEN" ? (
        <TokenEnrollmentPanels
          apiUrl={API_URL}
          mode="admin"
          view="hardware"
          currentUsername={currentUsername}
          users={adminUsers.map((user) => ({
            username: user.username,
            displayName: user.displayName,
          }))}
          embedded
        />
      ) : (
        <div
          className="client-authentication-mode-content"
          id="demo-certificate-revocations"
        >
          <div className="audit-heading">
            <div>
              <h2>Выпуск программных сертификатов</h2>
            </div>
          </div>

          <div className="client-authentication-mode-content">
            <div className="audit-heading">
              <button
                className="secondary"
                type="button"
                onClick={() => void refreshAutomatedEnrollment(false)}
                disabled={automatedLoading}
              >
                Обновить
              </button>
            </div>

            <form
              className="admin-form"
              onSubmit={(event) => {
                event.preventDefault();
                void requestAutomatedCertificateEnrollment();
              }}
            >
              <label>
                Пользователь
                <select
                  value={automatedUsername}
                  onChange={(event) => setAutomatedUsername(event.target.value)}
                  required
                  disabled={automatedLoading}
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
                Рабочее место для одноразовой установки
                <select
                  value={automatedDeviceId}
                  onChange={(event) => setAutomatedDeviceId(event.target.value)}
                  required
                  disabled={automatedLoading}
                >
                  <option value="">Выберите устройство</option>
                  {trustedDevices.map((device) => (
                    <option key={device.id} value={device.id}>
                      {device.name} ({device.platform}, {device.assuranceLevel})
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
                  value={automatedValidityDays}
                  onChange={(event) =>
                    setAutomatedValidityDays(Number(event.target.value))
                  }
                  required
                  disabled={automatedLoading}
                />
              </label>
              <button
                className="secondary"
                type="submit"
                disabled={
                  automatedLoading || !automatedUsername || !automatedDeviceId
                }
              >
                Отправить на согласование
              </button>
            </form>
            {trustedDevices.length === 0 && (
              <p className="certificate-feedback error-text">
                Нет активного доверенного Windows- или Linux-устройства с TPM.
              </p>
            )}
            {automatedError && (
              <p className="certificate-feedback error-text">
                {automatedError}
              </p>
            )}
            {automatedMessage && (
              <p className="certificate-feedback success-text">
                {automatedMessage}
              </p>
            )}

            <ScrollableTable
              className="audit-table-wrap"
              ariaLabel="Автоматизированные установки программных сертификатов"
              resetKey={`${softwareEnrollmentPages.currentPage}:${softwareEnrollments.length}`}
            >
              <table>
                <thead>
                  <tr>
                    <th>Пользователь</th>
                    <th>Место установки</th>
                    <th>Состояние</th>
                    <th>Создано</th>
                    <th>Серийный номер</th>
                    <th>Решение</th>
                    <th>Действие</th>
                  </tr>
                </thead>
                <tbody>
                  {softwareEnrollmentPages.pageRows.map((item) => (
                    <tr key={item.id}>
                      <td>
                        <code>{item.username}</code>
                      </td>
                      <td>
                        {item.trustedDeviceName}
                        <small>
                          {item.trustedDevicePlatform} ·{" "}
                          {item.keyProtection ?? "ожидается TPM-ключ"}
                          {item.keyAttestationLevel
                            ? ` · ${item.keyAttestationLevel}`
                            : ""}
                        </small>
                      </td>
                      <td>
                        <span
                          className={`approval-status approval-status-${item.status.toLowerCase()}`}
                        >
                          {SOFTWARE_ENROLLMENT_STATUS_LABELS[item.status]}
                        </span>
                        {["READY", "CLAIMED", "CERTIFICATE_ISSUED"].includes(
                          item.status,
                        ) && (
                          <small>
                            Действует до {formatBindingDate(item.expiresAt)}
                          </small>
                        )}
                        {item.failureMessage && (
                          <small>{item.failureMessage}</small>
                        )}
                      </td>
                      <td>{formatBindingDate(item.requestedAt)}</td>
                      <td>
                        <code>{item.certificateSerial ?? "-"}</code>
                      </td>
                      <td>
                        {item.decidedBy ? (
                          <>
                            <code>{item.decidedBy}</code>
                            <small>{formatBindingDate(item.decidedAt)}</small>
                            {item.decisionComment && (
                              <small>{item.decisionComment}</small>
                            )}
                          </>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td>
                        <div className="table-action-group">
                          {item.status === "APPROVED" &&
                            item.requestedBy.toLowerCase() ===
                              currentUsername.toLowerCase() && (
                            <button
                              type="button"
                              className="secondary table-action"
                              disabled={automatedLoading}
                              onClick={() =>
                                void downloadAutomatedCertificateInstaller(item)
                              }
                            >
                              Скачать установщик
                            </button>
                            )}
                          {["PENDING_APPROVAL", "APPROVED", "READY"].includes(
                            item.status,
                          ) &&
                            item.requestedBy.toLowerCase() ===
                              currentUsername.toLowerCase() && (
                              <button
                                type="button"
                                className="danger table-action"
                                disabled={automatedLoading}
                                onClick={() =>
                                  void cancelAutomatedCertificateEnrollment(
                                    item,
                                  )
                                }
                              >
                                Отменить заявку
                              </button>
                            )}
                          {!["PENDING_APPROVAL", "APPROVED", "READY"].includes(
                            item.status,
                          ) && "—"}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {softwareEnrollments.length === 0 && (
                    <tr>
                      <td colSpan={7}>Заявки ещё не создавались.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </ScrollableTable>
            <TablePagination
              ariaLabel="Страницы автоматизированных установок программных сертификатов"
              currentPage={softwareEnrollmentPages.currentPage}
              pageCount={softwareEnrollmentPages.pageCount}
              onPageChange={softwareEnrollmentPages.setPage}
            />
          </div>

          <h3>Заявки на изменение состояния сертификатов</h3>
          <ScrollableTable
            ariaLabel="Заявки на изменение состояния программных сертификатов"
            resetKey={`${certificateActionPages.currentPage}:${certificateActions.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Пользователь</th>
                  <th>Действие</th>
                  <th>Инициатор</th>
                  <th>Состояние</th>
                  <th>Решение</th>
                </tr>
              </thead>
              <tbody>
                {certificateActionPages.pageRows.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <code>{item.ownerUsername}</code>
                      <small>{item.certificateSerial}</small>
                    </td>
                    <td>
                      {AUTHENTICATION_ACTION_LABELS[item.action]}
                    </td>
                    <td>
                      <code>{item.requestedBy}</code>
                      <small>{formatBindingDate(item.requestedAt)}</small>
                    </td>
                    <td>{item.status}</td>
                    <td>
                      {item.decidedBy ? (
                        <>
                          <code>{item.decidedBy}</code>
                          <small>{formatBindingDate(item.decidedAt)}</small>
                          {item.decisionComment && (
                            <small>{item.decisionComment}</small>
                          )}
                        </>
                      ) : (
                        "Ожидается"
                      )}
                    </td>
                  </tr>
                ))}
                {certificateActions.length === 0 && (
                  <tr>
                    <td colSpan={5}>Заявки ещё не создавались.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы заявок на изменение сертификатов"
            currentPage={certificateActionPages.currentPage}
            pageCount={certificateActionPages.pageCount}
            onPageChange={certificateActionPages.setPage}
          />
        </div>
      )}

      {(certificateError || certificateActionRequestError) && (
        <p className="certificate-feedback error-text">
          {certificateError ?? certificateActionRequestError}
        </p>
      )}
      {(certificateMessage || certificateActionRequestMessage) && (
        <p className="certificate-feedback success-text">
          {certificateMessage ?? certificateActionRequestMessage}
        </p>
      )}

      <AuthenticationBindingsTable
        title="Актуальные сертификаты и токены пользователей"
        rows={currentBindings}
        error={bindingsError}
        onRefresh={() => void refreshBindings(false)}
        renderAction={renderCurrentBindingAction}
      />

      <AuthenticationBindingsTable
        title="История сертификатов и аппаратных токенов пользователей"
        rows={bindings}
        onRefresh={() => void refreshBindings(false)}
      />
    </section>
  );
}
