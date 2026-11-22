import { useCallback, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { ScrollableTable, TablePagination } from "./TablePagination";
import { usePaginatedRows } from "./useTablePagination";
import { csrfFetch, requestJson } from "./api";
import { useVisibilityPolling } from "./useVisibilityPolling";

type EnrollmentStatus =
  | "PENDING_APPROVAL"
  | "APPROVED"
  | "REJECTED"
  | "READY_FOR_ENROLLMENT"
  | "CSR_RECEIVED"
  | "CERTIFICATE_ISSUED"
  | "FIRST_USE_PENDING"
  | "ACTIVE"
  | "CANCELLED"
  | "EXPIRED"
  | "FAILED";

interface EnrollmentRequest {
  id: string;
  username: string;
  operation: "NEW" | "REENROLL" | "REPLACE";
  status: EnrollmentStatus;
  requestedBy: string;
  requestedAt: string;
  enrollmentTicketExpiresAt: string | null;
  activationExpiresAt: string | null;
  deviceSerial: string | null;
  tokenId: string | null;
  failureMessage: string | null;
}

interface HardwareToken {
  id: string;
  ownerUsername: string;
  manufacturer: string;
  model: string;
  deviceSerial: string | null;
  certificateSerial: string;
  status:
    | "FIRST_USE_PENDING"
    | "ACTIVE"
    | "SUSPENDED"
    | "UNBOUND"
    | "REVOKED"
    | "REPLACED";
  certificateNotAfter: string;
}

interface HardwareTokenActionRequest {
  id: string;
  tokenId: string;
  token: HardwareToken;
  action: "SUSPEND" | "RESTORE" | "REVOKE";
  status: "PENDING" | "APPROVED" | "REJECTED" | "CANCELLED";
  requestedBy: string;
  requestedAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
}

interface TrustedDevice {
  id: string;
  name: string;
  platform: "WINDOWS" | "LINUX" | "MACOS" | "OTHER";
  assuranceLevel: "SOFTWARE" | "TPM_DECLARED" | "TPM_ATTESTED";
  status: "PENDING_PROOF" | "ACTIVE" | "SUSPENDED" | "REVOKED" | "DELETED";
  certificateSerial: string;
  certificateNotAfter: string;
  registeredBy: string;
  registeredAt: string;
  activatedAt: string | null;
  lastSeenAt: string | null;
}

interface TrustedDeviceDeletionRequest {
  id: string;
  deviceId: string;
  device: TrustedDevice;
  status: "PENDING" | "APPROVED" | "REJECTED" | "CANCELLED";
  requestedBy: string;
  requestedAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
}

interface TrustedDeviceEnrollmentRequest {
  id: string;
  deviceName: string;
  platform: "WINDOWS" | "LINUX" | "MACOS" | "OTHER";
  validityDays: number;
  justification: string;
  inventoryNumber: string | null;
  status:
    | "PENDING"
    | "APPROVED"
    | "REJECTED"
    | "CANCELLED"
    | "PACKAGE_ISSUED"
    | "COMPLETED"
    | "EXPIRED"
    | "FAILED";
  requestedBy: string;
  requestedAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionComment: string | null;
  enrollmentId: string | null;
  packageIssuedAt: string | null;
  packageSha256: string | null;
  completedAt: string | null;
  failureMessage: string | null;
}

interface PendingTrustedDeviceEnrollmentDecision {
  item: TrustedDeviceEnrollmentRequest;
  decision: "approve" | "reject";
}

interface PendingTokenInstallerDownload {
  item: EnrollmentRequest;
}

export interface EnrollmentUserOption {
  username: string;
  displayName: string;
}
interface Props {
  apiUrl: string;
  mode: "admin" | "approver";
  users?: EnrollmentUserOption[];
  embedded?: boolean;
  currentUsername?: string;
  view?: "hardware" | "trusted-devices";
}

const STATUS_LABELS: Record<EnrollmentStatus, string> = {
  PENDING_APPROVAL: "Ожидает согласования",
  APPROVED: "Одобрена — можно начать регистрацию",
  REJECTED: "Отклонена",
  READY_FOR_ENROLLMENT: "Одноразовый файл скачан",
  CSR_RECEIVED: "CSR принят",
  CERTIFICATE_ISSUED: "Сертификат выпущен, проверяется ключ",
  FIRST_USE_PENDING: "Ожидает первого входа владельца",
  ACTIVE: "Активна",
  CANCELLED: "Отменена",
  EXPIRED: "Истекла",
  FAILED: "Ошибка",
};
const TOKEN_STATUS_LABELS: Record<HardwareToken["status"], string> = {
  FIRST_USE_PENDING: "Ожидает первого входа",
  ACTIVE: "Активен",
  SUSPENDED: "Приостановлен",
  UNBOUND: "Отвязан",
  REVOKED: "Отозван",
  REPLACED: "Заменён",
};
const TOKEN_ACTION_LABELS: Record<
  HardwareTokenActionRequest["action"],
  string
> = {
  SUSPEND: "Приостановление",
  RESTORE: "Восстановление",
  REVOKE: "Окончательный отзыв",
};
const TOKEN_ACTION_STATUS_LABELS: Record<
  HardwareTokenActionRequest["status"],
  string
> = {
  PENDING: "Ожидает согласования",
  APPROVED: "Согласована и выполнена",
  REJECTED: "Отклонена",
  CANCELLED: "Отменена",
};
const TRUSTED_DEVICE_STATUS_LABELS: Record<TrustedDevice["status"], string> = {
  PENDING_PROOF: "Ожидает подтверждения",
  ACTIVE: "Активно",
  SUSPENDED: "Приостановлено",
  REVOKED: "Отозвано",
  DELETED: "Удалено",
};
const TRUSTED_DEVICE_DELETION_STATUS_LABELS: Record<
  TrustedDeviceDeletionRequest["status"],
  string
> = {
  PENDING: "Ожидает согласования",
  APPROVED: "Согласована и выполнена",
  REJECTED: "Отклонена",
  CANCELLED: "Отменена",
};
const TRUSTED_DEVICE_ENROLLMENT_STATUS_LABELS: Record<
  TrustedDeviceEnrollmentRequest["status"],
  string
> = {
  PENDING: "Ожидает согласования",
  APPROVED: "Согласована — пакет готов к выдаче",
  REJECTED: "Отклонена",
  CANCELLED: "Отменена",
  PACKAGE_ISSUED: "Пакет выдан — ожидается установка",
  COMPLETED: "Регистрация завершена",
  EXPIRED: "Срок регистрации истёк",
  FAILED: "Ошибка регистрации",
};
const TRUSTED_DEVICE_APPROVAL_TTL_MS = 5 * 60 * 1000;

function canReissueTrustedDevicePackage(
  item: TrustedDeviceEnrollmentRequest,
): boolean {
  if (
    !item.decidedAt ||
    !["APPROVED", "PACKAGE_ISSUED", "FAILED"].includes(item.status)
  ) {
    return false;
  }
  return (
    new Date(item.decidedAt).getTime() + TRUSTED_DEVICE_APPROVAL_TTL_MS >
    Date.now()
  );
}
const TRUSTED_DEVICE_ASSURANCE_LABELS: Record<
  TrustedDevice["assuranceLevel"],
  string
> = {
  SOFTWARE: "Программный ключ",
  TPM_DECLARED: "TPM (заявлен)",
  TPM_ATTESTED: "TPM (аттестован)",
};

function normalizeError(payload: unknown, fallback: string): string {
  if (payload && typeof payload === "object" && "message" in payload) {
    const message = (payload as { message?: string | string[] }).message;
    if (Array.isArray(message)) return message.join("; ");
    if (typeof message === "string" && message) return message;
  }
  return fallback;
}

export function TokenEnrollmentPanels({
  apiUrl,
  mode,
  users = [],
  embedded = false,
  currentUsername,
  view = "hardware",
}: Props) {
  const [requests, setRequests] = useState<EnrollmentRequest[]>([]);
  const [tokens, setTokens] = useState<HardwareToken[]>([]);
  const [tokenActions, setTokenActions] = useState<
    HardwareTokenActionRequest[]
  >([]);
  const [trustedDevices, setTrustedDevices] = useState<TrustedDevice[]>([]);
  const [deviceDeletionRequests, setDeviceDeletionRequests] = useState<
    TrustedDeviceDeletionRequest[]
  >([]);
  const [deviceEnrollmentRequests, setDeviceEnrollmentRequests] = useState<
    TrustedDeviceEnrollmentRequest[]
  >([]);
  const [deviceName, setDeviceName] = useState("");
  const [deviceValidityDays, setDeviceValidityDays] = useState(365);
  const [deviceJustification, setDeviceJustification] = useState("");
  const [deviceInventoryNumber, setDeviceInventoryNumber] = useState("");
  const [username, setUsername] = useState("");
  const [operation, setOperation] =
    useState<EnrollmentRequest["operation"]>("NEW");
  const [validityDays, setValidityDays] = useState(365);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string>();
  const [message, setMessage] = useState<string>();
  const [pendingTokenInstallerDownload, setPendingTokenInstallerDownload] =
    useState<PendingTokenInstallerDownload>();
  const [tokenDeviceSerial, setTokenDeviceSerial] = useState("");
  const [pendingDeviceEnrollmentDecision, setPendingDeviceEnrollmentDecision] =
    useState<PendingTrustedDeviceEnrollmentDecision>();
  const [deviceEnrollmentDecisionComment, setDeviceEnrollmentDecisionComment] =
    useState("");
  const openEnrollmentUsernames = useMemo(
    () =>
      new Set(
        requests
          .filter((item) =>
            [
              "PENDING_APPROVAL",
              "APPROVED",
              "READY_FOR_ENROLLMENT",
              "CSR_RECEIVED",
              "CERTIFICATE_ISSUED",
              "FIRST_USE_PENDING",
            ].includes(item.status),
          )
          .map((item) => item.username.toLowerCase()),
      ),
    [requests],
  );
  const pendingFirstUseRequests = useMemo(
    () => requests.filter((item) => item.status === "FIRST_USE_PENDING"),
    [requests],
  );
  const historicalAndActiveTokens = useMemo(
    () => tokens.filter((item) => item.status !== "FIRST_USE_PENDING"),
    [tokens],
  );
  const requestPages = usePaginatedRows(requests);
  const pendingFirstUsePages = usePaginatedRows(pendingFirstUseRequests);
  const tokenPages = usePaginatedRows(historicalAndActiveTokens);
  const tokenActionPages = usePaginatedRows(tokenActions);
  const trustedDevicePages = usePaginatedRows(trustedDevices);
  const deviceDeletionPages = usePaginatedRows(deviceDeletionRequests);
  const deviceEnrollmentPages = usePaginatedRows(deviceEnrollmentRequests);
  const endpoint =
    mode === "admin"
      ? "/admin/token-enrollments"
      : "/approver/token-enrollments";

  const request = useCallback(
    async <T,>(path: string, init?: RequestInit): Promise<T> =>
      requestJson<T>(
        apiUrl,
        path,
        init,
        (status, payload) =>
          new Error(normalizeError(payload, `HTTP ${status}`)),
      ),
    [apiUrl],
  );

  const refresh = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true);
      try {
        const failures: string[] = [];
        const load = async <T,>(
          label: string,
          path: string,
          apply: (rows: T) => void,
        ) => {
          try {
            apply(await request<T>(path));
          } catch (caught) {
            failures.push(
              `${label}: ${caught instanceof Error ? caught.message : "ошибка загрузки"}`,
            );
          }
        };

        const loads: Promise<void>[] = [];

        if (view !== "trusted-devices") {
          loads.push(
            load<EnrollmentRequest[]>(
              "Заявки на токены",
              endpoint,
              setRequests,
            ),
            load<HardwareTokenActionRequest[]>(
              "Заявки на операции с токенами",
              `/${mode}/token-enrollments/token-actions`,
              setTokenActions,
            ),
          );
          if (mode === "admin") {
            loads.push(
              load<HardwareToken[]>(
                "Аппаратные токены",
                "/admin/token-enrollments/tokens",
                setTokens,
              ),
            );
          }
        }

        if (view !== "hardware") {
          loads.push(
            load<TrustedDeviceEnrollmentRequest[]>(
              "Заявки на добавление рабочих мест",
              `/${mode}/trusted-devices/enrollment-requests`,
              setDeviceEnrollmentRequests,
            ),
            load<TrustedDevice[]>(
              "Доверенные устройства",
              `/${mode}/trusted-devices`,
              setTrustedDevices,
            ),
            load<TrustedDeviceDeletionRequest[]>(
              "Заявки на удаление рабочих мест",
              `/${mode}/trusted-devices/deletion-requests`,
              setDeviceDeletionRequests,
            ),
          );
        }

        await Promise.all(loads);
        setError(failures.length > 0 ? failures.join("; ") : undefined);
      } catch (caught) {
        setError(
          caught instanceof Error
            ? caught.message
            : "Не удалось загрузить регистрацию токенов",
        );
      } finally {
        if (!quiet) setLoading(false);
      }
    },
    [endpoint, mode, request, view],
  );

  useVisibilityPolling(() => refresh(true), 1_000, true, true);

  async function mutate(
    path: string,
    body?: object,
    success?: string,
  ): Promise<boolean> {
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      await request(path, {
        method: "POST",
        body: body ? JSON.stringify(body) : undefined,
      });
      setMessage(success);
      await refresh(true);
      return true;
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "Операция не выполнена",
      );
      return false;
    } finally {
      setLoading(false);
    }
  }

  async function cancelTokenAction(item: HardwareTokenActionRequest) {
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      const cancelled = await request<HardwareTokenActionRequest>(
        `/admin/token-enrollments/token-actions/${item.id}/cancel`,
        { method: "POST" },
      );
      setTokenActions((current) =>
        current.map((candidate) =>
          candidate.id === cancelled.id ? cancelled : candidate,
        ),
      );
      setMessage("Заявка отменена");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Заявка не отменена");
    } finally {
      setLoading(false);
    }
  }

  async function decideTokenAction(
    item: HardwareTokenActionRequest,
    decision: "approve" | "reject",
  ) {
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      const decided = await request<HardwareTokenActionRequest>(
        `/approver/token-enrollments/token-actions/${item.id}/${decision}`,
        { method: "POST", body: JSON.stringify({}) },
      );
      setTokenActions((current) =>
        current.map((candidate) =>
          candidate.id === decided.id ? decided : candidate,
        ),
      );
      setMessage(
        decision === "approve"
          ? `${TOKEN_ACTION_LABELS[item.action]} согласовано и выполнено`
          : "Заявка отклонена",
      );
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "Решение не сохранено",
      );
    } finally {
      setLoading(false);
    }
  }

  async function requestDeviceDeletion(device: TrustedDevice) {
    if (
      !window.confirm(
        `Создать заявку на удаление рабочего места «${device.name}»? После согласования его сертификат и все активные сессии перестанут действовать.`,
      )
    )
      return;
    await mutate(
      `/admin/trusted-devices/${device.id}/request-deletion`,
      undefined,
      "Заявка на удаление отправлена согласующему",
    );
    deviceDeletionPages.setPage(0);
  }

  async function cancelDeviceDeletion(item: TrustedDeviceDeletionRequest) {
    await mutate(
      `/admin/trusted-devices/deletion-requests/${item.id}/cancel`,
      undefined,
      "Заявка удаления отменена",
    );
  }

  async function decideDeviceDeletion(
    item: TrustedDeviceDeletionRequest,
    decision: "approve" | "reject",
  ) {
    await mutate(
      `/approver/trusted-devices/deletion-requests/${item.id}/${decision}`,
      {},
      decision === "approve"
        ? "Удаление согласовано и выполнено"
        : "Заявка удаления отклонена",
    );
  }

  async function createDeviceEnrollmentRequest(
    event: FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault();
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      const created = await request<TrustedDeviceEnrollmentRequest>(
        "/admin/trusted-devices/enrollment-requests",
        {
          method: "POST",
          body: JSON.stringify({
            name: deviceName,
            platform: "WINDOWS",
            validityDays: deviceValidityDays,
            justification: deviceJustification,
            inventoryNumber: deviceInventoryNumber || undefined,
          }),
        },
      );
      setDeviceEnrollmentRequests((current) => [created, ...current]);
      deviceEnrollmentPages.setPage(0);
      setDeviceName("");
      setDeviceJustification("");
      setDeviceInventoryNumber("");
      setMessage("Заявка на добавление рабочего места отправлена согласующему");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Заявка не создана");
    } finally {
      setLoading(false);
    }
  }

  async function cancelDeviceEnrollmentRequest(
    item: TrustedDeviceEnrollmentRequest,
  ) {
    await mutate(
      `/admin/trusted-devices/enrollment-requests/${item.id}/cancel`,
      undefined,
      "Заявка добавления рабочего места отменена",
    );
  }

  async function decideDeviceEnrollmentRequest(
    item: TrustedDeviceEnrollmentRequest,
    decision: "approve" | "reject",
    comment: string,
  ) {
    const saved = await mutate(
      `/approver/trusted-devices/enrollment-requests/${item.id}/${decision}`,
      { comment: comment.trim() || undefined },
      decision === "approve" ? "Добавление согласовано" : "Заявка отклонена",
    );
    if (!saved) return;
    setPendingDeviceEnrollmentDecision(undefined);
    setDeviceEnrollmentDecisionComment("");
  }

  function openDeviceEnrollmentDecision(
    item: TrustedDeviceEnrollmentRequest,
    decision: "approve" | "reject",
  ) {
    setError(undefined);
    setMessage(undefined);
    setDeviceEnrollmentDecisionComment("");
    setPendingDeviceEnrollmentDecision({ item, decision });
  }

  function closeDeviceEnrollmentDecision() {
    if (loading) return;
    setPendingDeviceEnrollmentDecision(undefined);
    setDeviceEnrollmentDecisionComment("");
  }

  function submitDeviceEnrollmentDecision(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!pendingDeviceEnrollmentDecision) return;
    const comment = deviceEnrollmentDecisionComment.trim();
    if (pendingDeviceEnrollmentDecision.decision === "reject" && !comment) {
      setError("Укажите причину отклонения заявки");
      return;
    }
    void decideDeviceEnrollmentRequest(
      pendingDeviceEnrollmentDecision.item,
      pendingDeviceEnrollmentDecision.decision,
      comment,
    );
  }

  async function downloadDeviceEnrollmentPackage(
    item: TrustedDeviceEnrollmentRequest,
  ) {
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      const response = await csrfFetch(
        `${apiUrl}/admin/trusted-devices/enrollment-requests/${item.id}/download-package`,
        {
          method: "POST",
          cache: "no-store",
          credentials: "include",
          headers: { Accept: "application/octet-stream" },
        },
      );
      if (!response.ok) {
        const text = await response.text();
        let payload: unknown = text;
        try {
          payload = JSON.parse(text) as unknown;
        } catch {
          // Infrastructure errors may be plain text.
        }
        throw new Error(normalizeError(payload, `HTTP ${response.status}`));
      }
      const disposition = response.headers.get("Content-Disposition") ?? "";
      const filename =
        disposition.match(/filename="([^"]+)"/i)?.[1] ??
        `trusted-workstation-${item.id.slice(0, 8)}.cmd`;
      const checksum = response.headers.get("X-Package-SHA256") ?? "";
      const downloadUrl = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = downloadUrl;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(downloadUrl);
      setMessage(
        `Единый установочный файл скачан. SHA-256: ${checksum || "см. запись заявки после обновления"}. Перенесите файл на новое рабочее место и запустите его. Распаковка, регистрация TPM, установка сертификатов, локального агента и помощника Рутокена выполняются автоматически.`,
      );
      await refresh(true);
    } catch (caught) {
      setError(
        caught instanceof Error
          ? caught.message
          : "Не удалось скачать пакет регистрации",
      );
    } finally {
      setLoading(false);
    }
  }

  async function createEnrollment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!username) return;
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      const created = await request<EnrollmentRequest>(
        "/admin/token-enrollments",
        {
          method: "POST",
          body: JSON.stringify({ username, operation, validityDays }),
        },
      );
      setRequests((current) => [
        created,
        ...current.filter((item) => item.id !== created.id),
      ]);
      requestPages.setPage(0);
      setMessage("Заявка отправлена независимому согласующему.");
      await refresh(true);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Заявка не создана");
    } finally {
      setLoading(false);
    }
  }

  async function downloadEnrollmentScript(
    item: EnrollmentRequest,
    deviceSerial: string,
  ) {
    if (!/^[A-Za-z0-9._:-]{3,128}$/.test(deviceSerial.trim())) {
      setError(
        "Серийный номер должен содержать от 3 до 128 букв, цифр или символов . _ : -",
      );
      return;
    }
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      const response = await csrfFetch(
        `${apiUrl}/admin/token-enrollments/${item.id}/download-script`,
        {
          method: "POST",
          cache: "no-store",
          credentials: "include",
          headers: {
            Accept: "text/plain",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ deviceSerial: deviceSerial.trim() }),
        },
      );
      if (!response.ok) {
        const text = await response.text();
        let payload: unknown = text;
        try {
          payload = JSON.parse(text) as unknown;
        } catch {
          // Infrastructure errors may be returned as plain text.
        }
        throw new Error(normalizeError(payload, `HTTP ${response.status}`));
      }
      const blob = await response.blob();
      const downloadUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = downloadUrl;
      link.download = `Регистрация-токена-${item.username}.cmd`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(downloadUrl);
      setRequests((current) =>
        current.map((requestItem) =>
          requestItem.id === item.id
            ? { ...requestItem, status: "READY_FOR_ENROLLMENT" }
            : requestItem,
        ),
      );
      setMessage(
        `Одноразовый файл скачан. Вставьте указанный токен и выполните .\\Регистрация-токена-${item.username}.cmd. Дополнительные параметры не требуются; после первой попытки эта копия больше не действует.`,
      );
      await refresh(true);
      setPendingTokenInstallerDownload(undefined);
      setTokenDeviceSerial("");
    } catch (caught) {
      setError(
        caught instanceof Error
          ? caught.message
          : "Не удалось скачать скрипт регистрации",
      );
    } finally {
      setLoading(false);
    }
  }

  function openTokenInstallerDownload(item: EnrollmentRequest) {
    setError(undefined);
    setMessage(undefined);
    setTokenDeviceSerial("");
    setPendingTokenInstallerDownload({ item });
  }

  function closeTokenInstallerDownload() {
    if (loading) return;
    setPendingTokenInstallerDownload(undefined);
    setTokenDeviceSerial("");
    setError(undefined);
  }

  function submitTokenInstallerDownload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!pendingTokenInstallerDownload) return;
    const deviceSerial = tokenDeviceSerial.trim();
    if (!/^[A-Za-z0-9._:-]{3,128}$/.test(deviceSerial)) {
      setError(
        "Серийный номер должен содержать от 3 до 128 букв, цифр или символов . _ : -",
      );
      return;
    }
    void downloadEnrollmentScript(
      pendingTokenInstallerDownload.item,
      deviceSerial,
    );
  }

  const RootElement = embedded ? "div" : "section";
  return (
    <RootElement
      className={
        embedded
          ? `client-authentication-mode-content token-enrollment-panel token-enrollment-panel-${mode}`
          : `admin-panel token-enrollment-panel token-enrollment-panel-${mode}`
      }
      id={
        embedded
          ? undefined
          : view === "trusted-devices"
            ? "trusted-devices-page"
            : "hardware-tokens"
      }
    >
      <div className="audit-heading">
        <div>
          <h2>
            {view === "trusted-devices"
              ? mode === "admin"
                ? "Управление доверенными рабочими местами"
                : "Согласование доверенных рабочих мест"
              : mode === "admin"
                ? "Выдача и привязка аппаратных токенов"
                : "Согласование выдачи аппаратных токенов"}
          </h2>
        </div>
        <button
          type="button"
          className="secondary"
          disabled={loading}
          onClick={() => void refresh()}
        >
          Обновить
        </button>
      </div>
      {error && <p className="certificate-feedback error-text">{error}</p>}
      {message && (
        <p className="certificate-feedback success-text">{message}</p>
      )}

      {view !== "trusted-devices" && (
        <>
          {mode === "admin" && (
            <form
              className="admin-form compact-form"
              onSubmit={(event) => void createEnrollment(event)}
            >
              <label>
                Пользователь
                <select
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                >
                  <option value="">Выберите пользователя</option>
                  {users.map((user) => (
                    <option
                      key={user.username}
                      value={user.username}
                      disabled={openEnrollmentUsernames.has(
                        user.username.toLowerCase(),
                      )}
                    >
                      {user.displayName} ({user.username})
                      {openEnrollmentUsernames.has(user.username.toLowerCase())
                        ? " — заявка уже создана"
                        : ""}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Операция
                <select
                  value={operation}
                  onChange={(e) =>
                    setOperation(
                      e.target.value as EnrollmentRequest["operation"],
                    )
                  }
                >
                  <option value="NEW">
                    Новый токен (ранее не регистрировался)
                  </option>
                  <option value="REENROLL">
                    Перевыпуск (тот же физический токен)
                  </option>
                  <option value="REPLACE">
                    Замена (другой токен пользователя)
                  </option>
                </select>
              </label>
              <label>
                Срок, дней
                <input
                  type="number"
                  min={1}
                  max={825}
                  value={validityDays}
                  onChange={(e) => setValidityDays(Number(e.target.value))}
                />
              </label>
              <button
                type="submit"
                disabled={
                  loading ||
                  !username ||
                  openEnrollmentUsernames.has(username.toLowerCase())
                }
              >
                Создать заявку
              </button>
            </form>
          )}

          <h3>Заявки</h3>
          <ScrollableTable
            ariaLabel="Заявки регистрации токенов"
            resetKey={`${requestPages.currentPage}:${requests.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Пользователь</th>
                  <th>Операция</th>
                  <th>Статус</th>
                  <th>Создана</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {requestPages.pageRows.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <code>{item.username}</code>
                      <small>Администратор: {item.requestedBy}</small>
                    </td>
                    <td>{item.operation}</td>
                    <td>
                      <span
                        className={`approval-status approval-status-${item.status.toLowerCase()}`}
                      >
                        {STATUS_LABELS[item.status]}
                      </span>
                      {item.failureMessage && (
                        <small>{item.failureMessage}</small>
                      )}
                    </td>
                    <td>
                      {new Date(item.requestedAt).toLocaleString("ru-RU")}
                    </td>
                    <td>
                      <div className="table-action-group">
                        {mode === "approver" &&
                          item.status === "PENDING_APPROVAL" && (
                            <>
                              <button
                                type="button"
                                disabled={loading}
                                onClick={() =>
                                  void mutate(
                                    `${endpoint}/${item.id}/approve`,
                                    {},
                                    "Заявка одобрена",
                                  )
                                }
                              >
                                Одобрить
                              </button>
                              <button
                                type="button"
                                className="danger table-action"
                                disabled={loading}
                                onClick={() =>
                                  void mutate(
                                    `${endpoint}/${item.id}/reject`,
                                    {},
                                    "Заявка отклонена",
                                  )
                                }
                              >
                                Отклонить
                              </button>
                            </>
                          )}
                        {mode === "admin" && item.status === "APPROVED" && (
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() => openTokenInstallerDownload(item)}
                          >
                            Скачать скрипт
                          </button>
                        )}
                        {mode === "admin" &&
                          [
                            "PENDING_APPROVAL",
                            "APPROVED",
                            "READY_FOR_ENROLLMENT",
                          ].includes(item.status) &&
                          item.requestedBy.toLowerCase() ===
                            (currentUsername ?? "").toLowerCase() && (
                            <button
                              type="button"
                              className="secondary table-action"
                              disabled={loading}
                              onClick={() =>
                                void mutate(
                                  `${endpoint}/${item.id}/cancel`,
                                  {},
                                  "Заявка отменена",
                                )
                              }
                            >
                              Отменить
                            </button>
                          )}
                      </div>
                    </td>
                  </tr>
                ))}
                {requests.length === 0 && (
                  <tr>
                    <td colSpan={5}>Заявок нет.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы заявок регистрации токенов"
            currentPage={requestPages.currentPage}
            pageCount={requestPages.pageCount}
            onPageChange={requestPages.setPage}
          />

          <h3>Ожидают первого входа</h3>
          <ScrollableTable
            ariaLabel="Токены, зарезервированные до первого входа"
            resetKey={`${pendingFirstUsePages.currentPage}:${pendingFirstUseRequests.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Предполагаемый владелец</th>
                  <th>Устройство</th>
                  <th>Состояние</th>
                  <th>Активировать до</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {pendingFirstUsePages.pageRows.map((item) => (
                  <tr key={`pending-${item.id}`}>
                    <td>
                      <code>{item.username}</code>
                    </td>
                    <td>
                      <code>{item.deviceSerial ?? "—"}</code>
                    </td>
                    <td>Ожидает первого входа</td>
                    <td>
                      {item.activationExpiresAt
                        ? new Date(item.activationExpiresAt).toLocaleString(
                            "ru-RU",
                          )
                        : "—"}
                    </td>
                    <td>
                      {mode === "admin" &&
                      item.requestedBy.toLowerCase() ===
                        (currentUsername ?? "").toLowerCase() ? (
                        <button
                          type="button"
                          className="secondary table-action"
                          disabled={loading}
                          onClick={() =>
                            void mutate(
                              `${endpoint}/${item.id}/cancel`,
                              {},
                              "Регистрация отменена",
                            )
                          }
                        >
                          Отменить регистрацию
                        </button>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
                {pendingFirstUseRequests.length === 0 && (
                  <tr>
                    <td colSpan={5}>Токенов, ожидающих первого входа, нет.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы токенов, ожидающих первого входа"
            currentPage={pendingFirstUsePages.currentPage}
            pageCount={pendingFirstUsePages.pageCount}
            onPageChange={pendingFirstUsePages.setPage}
          />

          <h3>Заявки на изменение состояния токенов</h3>
          <ScrollableTable
            ariaLabel="Заявки на приостановление и отзыв аппаратных токенов"
            resetKey={`${mode}:${tokenActionPages.currentPage}:${tokenActions.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Владелец и токен</th>
                  <th>Операция</th>
                  <th>Статус</th>
                  <th>Инициатор</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {tokenActionPages.pageRows.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <code>{item.token.ownerUsername}</code>
                      <small>
                        Устройство: {item.token.deviceSerial ?? item.token.id}
                      </small>
                    </td>
                    <td>{TOKEN_ACTION_LABELS[item.action]}</td>
                    <td>
                      <span
                        className={`approval-status approval-status-${item.status.toLowerCase()}`}
                      >
                        {TOKEN_ACTION_STATUS_LABELS[item.status]}
                      </span>
                      {item.decidedBy && (
                        <small>
                          {item.status === "CANCELLED"
                            ? "Отменил"
                            : "Согласующий"}
                          : {item.decidedBy}
                        </small>
                      )}
                      {item.decisionComment && (
                        <small>{item.decisionComment}</small>
                      )}
                    </td>
                    <td>
                      <code>{item.requestedBy}</code>
                      <small>
                        {new Date(item.requestedAt).toLocaleString("ru-RU")}
                      </small>
                    </td>
                    <td>
                      {mode === "approver" && item.status === "PENDING" ? (
                        <div className="table-action-group">
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() =>
                              void decideTokenAction(item, "approve")
                            }
                          >
                            Согласовать
                          </button>
                          <button
                            type="button"
                            className="danger table-action"
                            disabled={loading}
                            onClick={() =>
                              void decideTokenAction(item, "reject")
                            }
                          >
                            Отклонить
                          </button>
                        </div>
                      ) : mode === "admin" && item.status === "PENDING" ? (
                        <button
                          type="button"
                          className="secondary table-action"
                          disabled={loading}
                          onClick={() => void cancelTokenAction(item)}
                        >
                          Отменить заявку
                        </button>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
                {tokenActions.length === 0 && (
                  <tr>
                    <td colSpan={5}>
                      Заявок на изменение состояния токенов нет.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы заявок на изменение состояния токенов"
            currentPage={tokenActionPages.currentPage}
            pageCount={tokenActionPages.pageCount}
            onPageChange={tokenActionPages.setPage}
          />
        </>
      )}

      {view !== "hardware" && (
        <>
          <h3 id="trusted-device-enrollment">
            Добавление доверенного рабочего места
          </h3>
          {mode === "admin" && (
            <form
              className="admin-form compact-form"
              onSubmit={(event) => void createDeviceEnrollmentRequest(event)}
            >
              <label>
                Название машины
                <input
                  required
                  minLength={3}
                  maxLength={128}
                  value={deviceName}
                  onChange={(event) => setDeviceName(event.target.value)}
                  placeholder="WINDOWS-VM"
                />
              </label>
              <label>
                Платформа
                <select value="WINDOWS" disabled>
                  <option value="WINDOWS">Windows с TPM 2.0</option>
                </select>
              </label>
              <label>
                Срок сертификата, дней
                <input
                  required
                  type="number"
                  min={1}
                  max={825}
                  value={deviceValidityDays}
                  onChange={(event) =>
                    setDeviceValidityDays(Number(event.target.value))
                  }
                />
              </label>
              <label>
                Инвентарный номер
                <input
                  maxLength={128}
                  value={deviceInventoryNumber}
                  onChange={(event) =>
                    setDeviceInventoryNumber(event.target.value)
                  }
                  placeholder="Необязательно"
                />
              </label>
              <label className="full-width-field">
                Обоснование
                <textarea
                  required
                  minLength={10}
                  maxLength={1000}
                  value={deviceJustification}
                  onChange={(event) =>
                    setDeviceJustification(event.target.value)
                  }
                  placeholder="Для чего требуется новое доверенное рабочее место"
                />
              </label>
              <button type="submit" disabled={loading}>
                Создать заявку
              </button>
            </form>
          )}

          <ScrollableTable
            ariaLabel="Заявки на добавление доверенных рабочих мест"
            resetKey={`${mode}:${deviceEnrollmentPages.currentPage}:${deviceEnrollmentRequests.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Рабочее место</th>
                  <th>Параметры</th>
                  <th>Обоснование</th>
                  <th>Статус</th>
                  <th>Инициатор и решение</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {deviceEnrollmentPages.pageRows.map((item) => (
                  <tr key={item.id}>
                    <td>
                      {item.deviceName}
                      <small>
                        ID заявки: <code>{item.id}</code>
                      </small>
                      {item.inventoryNumber && (
                        <small>Инв. № {item.inventoryNumber}</small>
                      )}
                    </td>
                    <td>
                      {item.platform}
                      <small>Сертификат: {item.validityDays} дн.</small>
                      {item.packageIssuedAt && (
                        <small>
                          Пакет впервые выдан:{" "}
                          {new Date(item.packageIssuedAt).toLocaleString(
                            "ru-RU",
                          )}
                        </small>
                      )}
                      {item.decidedAt && item.status !== "REJECTED" && (
                        <small>
                          Завершить регистрацию до:{" "}
                          {new Date(
                            new Date(item.decidedAt).getTime() +
                              TRUSTED_DEVICE_APPROVAL_TTL_MS,
                          ).toLocaleString("ru-RU")}
                        </small>
                      )}
                    </td>
                    <td>{item.justification}</td>
                    <td>
                      <span
                        className={`approval-status approval-status-${item.status.toLowerCase()}`}
                      >
                        {TRUSTED_DEVICE_ENROLLMENT_STATUS_LABELS[item.status]}
                      </span>
                      {item.packageSha256 && (
                        <small>
                          SHA-256: <code>{item.packageSha256}</code>
                        </small>
                      )}
                      {item.failureMessage && (
                        <small>{item.failureMessage}</small>
                      )}
                    </td>
                    <td>
                      <code>{item.requestedBy}</code>
                      <small>
                        {new Date(item.requestedAt).toLocaleString("ru-RU")}
                      </small>
                      {item.decidedBy && (
                        <small>
                          Решение: <code>{item.decidedBy}</code>
                        </small>
                      )}
                      {item.decisionComment && (
                        <small>{item.decisionComment}</small>
                      )}
                    </td>
                    <td>
                      {mode === "approver" && item.status === "PENDING" ? (
                        <div className="table-action-group">
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() =>
                              openDeviceEnrollmentDecision(item, "approve")
                            }
                          >
                            Согласовать
                          </button>
                          <button
                            type="button"
                            className="danger table-action"
                            disabled={loading}
                            onClick={() =>
                              openDeviceEnrollmentDecision(item, "reject")
                            }
                          >
                            Отклонить
                          </button>
                        </div>
                      ) : mode === "admin" &&
                        item.status === "PENDING" &&
                        item.requestedBy.toLowerCase() ===
                          currentUsername?.toLowerCase() ? (
                        <button
                          type="button"
                          className="secondary table-action"
                          disabled={loading}
                          onClick={() =>
                            void cancelDeviceEnrollmentRequest(item)
                          }
                        >
                          Отменить заявку
                        </button>
                      ) : mode === "admin" &&
                        canReissueTrustedDevicePackage(item) &&
                        item.requestedBy.toLowerCase() ===
                          currentUsername?.toLowerCase() ? (
                        <button
                          type="button"
                          disabled={loading}
                          onClick={() =>
                            void downloadDeviceEnrollmentPackage(item)
                          }
                        >
                          {item.status === "APPROVED"
                            ? "Скачать пакет регистрации"
                            : item.status === "PACKAGE_ISSUED"
                              ? "Скачать новый пакет повторно"
                              : "Повторить регистрацию и скачать новый пакет"}
                        </button>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
                {deviceEnrollmentRequests.length === 0 && (
                  <tr>
                    <td colSpan={6}>
                      Заявок на добавление доверенных рабочих мест нет.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы заявок на добавление доверенных рабочих мест"
            currentPage={deviceEnrollmentPages.currentPage}
            pageCount={deviceEnrollmentPages.pageCount}
            onPageChange={deviceEnrollmentPages.setPage}
          />

          <h3 id="trusted-devices">Доверенные устройства</h3>
          <ScrollableTable
            ariaLabel="Реестр доверенных устройств"
            resetKey={`${mode}:${trustedDevicePages.currentPage}:${trustedDevices.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Устройство</th>
                  <th>Платформа и защита ключа</th>
                  <th>Статус</th>
                  <th>Сертификат устройства</th>
                  <th>Регистрация и активность</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {trustedDevicePages.pageRows.map((device) => (
                  <tr key={device.id}>
                    <td>
                      {device.name}
                      <small>
                        ID: <code>{device.id}</code>
                      </small>
                    </td>
                    <td>
                      {device.platform}
                      <small>
                        {TRUSTED_DEVICE_ASSURANCE_LABELS[device.assuranceLevel]}
                      </small>
                    </td>
                    <td>
                      <span
                        className={`approval-status approval-status-${device.status.toLowerCase()}`}
                      >
                        {TRUSTED_DEVICE_STATUS_LABELS[device.status]}
                      </span>
                      {device.activatedAt && (
                        <small>
                          Активировано:{" "}
                          {new Date(device.activatedAt).toLocaleString("ru-RU")}
                        </small>
                      )}
                    </td>
                    <td>
                      <code className="serial-number">
                        {device.certificateSerial}
                      </code>
                      <small>
                        Действует до{" "}
                        {new Date(device.certificateNotAfter).toLocaleString(
                          "ru-RU",
                        )}
                      </small>
                    </td>
                    <td>
                      <code>{device.registeredBy}</code>
                      <small>
                        Зарегистрировано:{" "}
                        {new Date(device.registeredAt).toLocaleString("ru-RU")}
                      </small>
                      <small>
                        Последняя проверка:{" "}
                        {device.lastSeenAt
                          ? new Date(device.lastSeenAt).toLocaleString("ru-RU")
                          : "—"}
                      </small>
                    </td>
                    <td>
                      {mode === "admin"
                        ? (() => {
                            const pending = deviceDeletionRequests.find(
                              (item) =>
                                item.deviceId === device.id &&
                                item.status === "PENDING",
                            );
                            return pending ? (
                              <small>Удаление ожидает согласования</small>
                            ) : (
                              <button
                                type="button"
                                className="danger table-action"
                                disabled={loading}
                                onClick={() =>
                                  void requestDeviceDeletion(device)
                                }
                              >
                                Запросить удаление
                              </button>
                            );
                          })()
                        : "—"}
                    </td>
                  </tr>
                ))}
                {trustedDevices.length === 0 && (
                  <tr>
                    <td colSpan={6}>
                      Доверенные устройства ещё не зарегистрированы.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы доверенных устройств"
            currentPage={trustedDevicePages.currentPage}
            pageCount={trustedDevicePages.pageCount}
            onPageChange={trustedDevicePages.setPage}
          />

          <h3>Заявки на удаление доверенных устройств</h3>
          <ScrollableTable
            ariaLabel="Заявки на удаление доверенных устройств"
            resetKey={`${mode}:${deviceDeletionPages.currentPage}:${deviceDeletionRequests.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Рабочее место</th>
                  <th>Статус</th>
                  <th>Инициатор</th>
                  <th>Решение</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {deviceDeletionPages.pageRows.map((item) => (
                  <tr key={item.id}>
                    <td>
                      {item.device.name}
                      <small>
                        ID: <code>{item.deviceId}</code>
                      </small>
                    </td>
                    <td>
                      <span
                        className={`approval-status approval-status-${item.status.toLowerCase()}`}
                      >
                        {TRUSTED_DEVICE_DELETION_STATUS_LABELS[item.status]}
                      </span>
                    </td>
                    <td>
                      <code>{item.requestedBy}</code>
                      <small>
                        {new Date(item.requestedAt).toLocaleString("ru-RU")}
                      </small>
                    </td>
                    <td>
                      {item.decidedBy ? <code>{item.decidedBy}</code> : "—"}
                      {item.decidedAt && (
                        <small>
                          {new Date(item.decidedAt).toLocaleString("ru-RU")}
                        </small>
                      )}
                      {item.decisionComment && (
                        <small>{item.decisionComment}</small>
                      )}
                    </td>
                    <td>
                      {mode === "approver" && item.status === "PENDING" ? (
                        <div className="table-action-group">
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() =>
                              void decideDeviceDeletion(item, "approve")
                            }
                          >
                            Согласовать
                          </button>
                          <button
                            type="button"
                            className="danger table-action"
                            disabled={loading}
                            onClick={() =>
                              void decideDeviceDeletion(item, "reject")
                            }
                          >
                            Отклонить
                          </button>
                        </div>
                      ) : mode === "admin" &&
                        item.status === "PENDING" &&
                        item.requestedBy.toLowerCase() ===
                          currentUsername?.toLowerCase() ? (
                        <button
                          type="button"
                          className="secondary table-action"
                          disabled={loading}
                          onClick={() => void cancelDeviceDeletion(item)}
                        >
                          Отменить заявку
                        </button>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
                {deviceDeletionRequests.length === 0 && (
                  <tr>
                    <td colSpan={5}>
                      Заявок на удаление доверенных устройств нет.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы заявок на удаление доверенных устройств"
            currentPage={deviceDeletionPages.currentPage}
            pageCount={deviceDeletionPages.pageCount}
            onPageChange={deviceDeletionPages.setPage}
          />
        </>
      )}

      {mode === "admin" && view !== "trusted-devices" && (
        <>
          <h3>Аппаратные токены</h3>
          <ScrollableTable
            ariaLabel="Реестр аппаратных токенов"
            resetKey={`${tokenPages.currentPage}:${historicalAndActiveTokens.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Владелец</th>
                  <th>Устройство</th>
                  <th>Статус</th>
                  <th>Сертификат</th>
                </tr>
              </thead>
              <tbody>
                {tokenPages.pageRows.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <code>{item.ownerUsername}</code>
                      <small>
                        {item.status === "REPLACED"
                          ? "Прежний владелец — привязка заменена"
                          : item.status === "UNBOUND"
                            ? "Прежний владелец — токен отвязан"
                            : item.status === "REVOKED"
                              ? "Последний владелец — привязка отозвана"
                              : "Текущий владелец токена"}
                      </small>
                    </td>
                    <td>
                      {item.manufacturer} {item.model}
                      <small>
                        {item.deviceSerial ?? "Без серийного номера"}
                      </small>
                    </td>
                    <td>{TOKEN_STATUS_LABELS[item.status]}</td>
                    <td>
                      <code className="serial-number">
                        {item.certificateSerial}
                      </code>
                      <small>
                        Действует до{" "}
                        {new Date(item.certificateNotAfter).toLocaleString(
                          "ru-RU",
                        )}
                      </small>
                    </td>
                  </tr>
                ))}
                {historicalAndActiveTokens.length === 0 && (
                  <tr>
                    <td colSpan={4}>
                      Аппаратные токены ещё не зарегистрированы; определить их
                      владельца по данным PAM пока невозможно.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы аппаратных токенов"
            currentPage={tokenPages.currentPage}
            pageCount={tokenPages.pageCount}
            onPageChange={tokenPages.setPage}
          />
        </>
      )}

      {pendingDeviceEnrollmentDecision && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) {
              closeDeviceEnrollmentDecision();
            }
          }}
        >
          <section
            className="access-details-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="trusted-device-enrollment-decision-title"
          >
            <div className="access-details-heading">
              <h2 id="trusted-device-enrollment-decision-title">
                {pendingDeviceEnrollmentDecision.decision === "approve"
                  ? "Согласовать добавление рабочего места"
                  : "Отклонить добавление рабочего места"}
              </h2>
            </div>
            <form
              className="user-modal-form"
              onSubmit={submitDeviceEnrollmentDecision}
            >
              <p className="certificate-decision-target">
                Рабочее место: {pendingDeviceEnrollmentDecision.item.deviceName}
              </p>
              <label>
                {pendingDeviceEnrollmentDecision.decision === "reject"
                  ? "Причина отклонения"
                  : "Комментарий согласующего (необязательно)"}
                <textarea
                  className="certificate-decision-comment"
                  autoFocus
                  value={deviceEnrollmentDecisionComment}
                  onChange={(event) =>
                    setDeviceEnrollmentDecisionComment(event.target.value)
                  }
                  maxLength={1000}
                  required={
                    pendingDeviceEnrollmentDecision.decision === "reject"
                  }
                  disabled={loading}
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
                  disabled={loading}
                  onClick={closeDeviceEnrollmentDecision}
                >
                  Отмена
                </button>
                <button
                  className={
                    pendingDeviceEnrollmentDecision.decision === "reject"
                      ? "danger"
                      : ""
                  }
                  type="submit"
                  disabled={loading}
                >
                  {loading
                    ? "Сохранение…"
                    : pendingDeviceEnrollmentDecision.decision === "approve"
                      ? "Согласовать"
                      : "Отклонить"}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}

      {pendingTokenInstallerDownload && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) {
              closeTokenInstallerDownload();
            }
          }}
        >
          <section
            className="access-details-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="token-installer-download-title"
          >
            <div className="access-details-heading">
              <h2 id="token-installer-download-title">
                Скачать скрипт привязки токена
              </h2>
            </div>
            <form
              className="user-modal-form"
              onSubmit={submitTokenInstallerDownload}
            >
              <p className="certificate-decision-target">
                Пользователь: {pendingTokenInstallerDownload.item.username}
              </p>
              <label>
                Серийный номер аппаратного токена
                <input
                  autoFocus
                  value={tokenDeviceSerial}
                  onChange={(event) => setTokenDeviceSerial(event.target.value)}
                  minLength={3}
                  maxLength={128}
                  pattern="[A-Za-z0-9._:-]{3,128}"
                  title="От 3 до 128 букв, цифр или символов . _ : -"
                  required
                  disabled={loading}
                />
              </label>
              <small>
                Укажите серийный номер именно того токена, который будет
                привязан к пользователю.
              </small>
              {error && (
                <p className="user-modal-feedback error-text" role="alert">
                  {error}
                </p>
              )}
              <div className="resource-modal-actions">
                <button
                  className="secondary"
                  type="button"
                  disabled={loading}
                  onClick={closeTokenInstallerDownload}
                >
                  Отмена
                </button>
                <button type="submit" disabled={loading}>
                  {loading ? "Подготовка…" : "Скачать скрипт"}
                </button>
              </div>
            </form>
          </section>
        </div>
      )}
    </RootElement>
  );
}
