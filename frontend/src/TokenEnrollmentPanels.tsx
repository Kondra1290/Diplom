import { useCallback, useState } from "react";
import type { FormEvent } from "react";
import { ScrollableTable, TablePagination } from "./TablePagination";
import { usePaginatedRows } from "./useTablePagination";
import { requestJson } from "./api";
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
  failureMessage: string | null;
  testRebindSourceTokenId: string | null;
  testRebindSourceOwner: string | null;
  testRebindSourceCertificateSerial: string | null;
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
  action: "SUSPEND" | "REVOKE";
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
  status: "PENDING_PROOF" | "ACTIVE" | "SUSPENDED" | "REVOKED";
  certificateSerial: string;
  certificateNotAfter: string;
  registeredBy: string;
  registeredAt: string;
  activatedAt: string | null;
  lastSeenAt: string | null;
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
};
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
}: Props) {
  const [requests, setRequests] = useState<EnrollmentRequest[]>([]);
  const [tokens, setTokens] = useState<HardwareToken[]>([]);
  const [tokenActions, setTokenActions] = useState<
    HardwareTokenActionRequest[]
  >([]);
  const [trustedDevices, setTrustedDevices] = useState<TrustedDevice[]>([]);
  const [username, setUsername] = useState("");
  const [operation, setOperation] =
    useState<EnrollmentRequest["operation"]>("NEW");
  const [validityDays, setValidityDays] = useState(365);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string>();
  const [message, setMessage] = useState<string>();
  const requestPages = usePaginatedRows(requests);
  const tokenPages = usePaginatedRows(tokens);
  const tokenActionPages = usePaginatedRows(tokenActions);
  const trustedDevicePages = usePaginatedRows(trustedDevices);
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
        if (mode === "admin") {
          const [requestRows, tokenRows, tokenActionRows, deviceRows] = await Promise.all([
            request<EnrollmentRequest[]>(endpoint),
            request<HardwareToken[]>("/admin/token-enrollments/tokens"),
            request<HardwareTokenActionRequest[]>(
              "/admin/token-enrollments/token-actions",
            ),
            request<TrustedDevice[]>("/admin/trusted-devices"),
          ]);
          setRequests(requestRows);
          setTokens(tokenRows);
          setTokenActions(tokenActionRows);
          setTrustedDevices(deviceRows);
        } else {
          const [requestRows, tokenActionRows, deviceRows] = await Promise.all([
            request<EnrollmentRequest[]>(endpoint),
            request<HardwareTokenActionRequest[]>(
              "/approver/token-enrollments/token-actions",
            ),
            request<TrustedDevice[]>("/approver/trusted-devices"),
          ]);
          setRequests(requestRows);
          setTokenActions(tokenActionRows);
          setTrustedDevices(deviceRows);
        }
        setError(undefined);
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
    [endpoint, mode, request],
  );

  useVisibilityPolling(() => refresh(true), 1_000, true, true);

  async function mutate(path: string, body?: object, success?: string) {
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
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "Операция не выполнена",
      );
    } finally {
      setLoading(false);
    }
  }

  async function createTokenAction(
    token: HardwareToken,
    action: HardwareTokenActionRequest["action"],
  ) {
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      const created = await request<HardwareTokenActionRequest>(
        `/admin/token-enrollments/tokens/${token.id}/${action === "SUSPEND" ? "suspend" : "revoke"}`,
        { method: "POST" },
      );
      setTokenActions((current) => [
        created,
        ...current.filter((item) => item.id !== created.id),
      ]);
      tokenActionPages.setPage(0);
      setMessage(
        action === "SUSPEND"
          ? "Заявка на приостановление отправлена согласующему"
          : "Заявка на отзыв отправлена согласующему",
      );
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "Заявка не создана",
      );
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
      setError(
        caught instanceof Error ? caught.message : "Заявка не отменена",
      );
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

  async function downloadEnrollmentScript(item: EnrollmentRequest) {
    const deviceSerial = window.prompt(
      "Введите серийный номер подключаемого аппаратного токена",
      "",
    );
    if (deviceSerial === null) return;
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
      const response = await fetch(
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
      setMessage(
        `Одноразовый файл скачан. Вставьте указанный токен и выполните .\\Регистрация-токена-${item.username}.cmd. Дополнительные параметры не требуются; после первой попытки эта копия больше не действует.`,
      );
      await refresh(true);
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

  const RootElement = embedded ? "div" : "section";
  return (
    <RootElement
      className={
        embedded
          ? `client-authentication-mode-content token-enrollment-panel token-enrollment-panel-${mode}`
          : `admin-panel token-enrollment-panel token-enrollment-panel-${mode}`
      }
      id={embedded ? undefined : "hardware-tokens"}
    >
      <div className="audit-heading">
        <div>
          <p className="eyebrow">Основной способ аутентификации</p>
          <h2>
            {mode === "admin"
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
      <p>
        Аппаратный токен является основным способом входа. Программные
        сертификаты применяются только в демонстрационном контуре из-за
        наличия одного физического токена и не используются параллельно с
        токеном одного пользователя. Постоянная привязка рабочего места
        отсутствует. После согласования
        администратор скачивает одноразовый скрипт. Файлы проекта на рабочем
        месте не требуются; PIN-код запрашивает системное окно криптопровайдера.
      </p>
      {error && <p className="certificate-feedback error-text">{error}</p>}
      {message && (
        <p className="certificate-feedback success-text">{message}</p>
      )}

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
                <option key={user.username} value={user.username}>
                  {user.displayName} ({user.username})
                </option>
              ))}
            </select>
          </label>
          <label>
            Операция
            <select
              value={operation}
              onChange={(e) =>
                setOperation(e.target.value as EnrollmentRequest["operation"])
              }
            >
              <option value="NEW">Новый токен</option>
              <option value="REENROLL">Перевыпуск</option>
              <option value="REPLACE">Замена</option>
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
          <button type="submit" disabled={loading || !username}>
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
                  {item.failureMessage && <small>{item.failureMessage}</small>}
                </td>
                <td>{new Date(item.requestedAt).toLocaleString("ru-RU")}</td>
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
                    {mode === "admin" &&
                      ["APPROVED", "FAILED"].includes(item.status) && (
                        <button
                          type="button"
                          disabled={loading}
                          onClick={() => void downloadEnrollmentScript(item)}
                        >
                          {item.status === "FAILED"
                            ? "Скачать новый скрипт"
                            : "Начать регистрацию"}
                        </button>
                      )}
                    {mode === "admin" &&
                      [
                        "PENDING_APPROVAL",
                        "APPROVED",
                        "READY_FOR_ENROLLMENT",
                      ].includes(item.status) && (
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
                      {item.status === "CANCELLED" ? "Отменил" : "Согласующий"}: {item.decidedBy}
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
                        onClick={() => void decideTokenAction(item, "approve")}
                      >
                        Согласовать
                      </button>
                      <button
                        type="button"
                        className="danger table-action"
                        disabled={loading}
                        onClick={() => void decideTokenAction(item, "reject")}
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
                <td colSpan={5}>Заявок на изменение состояния токенов нет.</td>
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

      <h3 id="trusted-devices">Доверенные устройства</h3>
      <p>
        Реестр рабочих мест, для которых выпущен отдельный сертификат
        устройства. Сейчас записи используются в экспериментальном сценарии
        автоматической установки программного сертификата.
      </p>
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
                      Активировано: {new Date(device.activatedAt).toLocaleString("ru-RU")}
                    </small>
                  )}
                </td>
                <td>
                  <code className="serial-number">
                    {device.certificateSerial}
                  </code>
                  <small>
                    Действует до{" "}
                    {new Date(device.certificateNotAfter).toLocaleString("ru-RU")}
                  </small>
                </td>
                <td>
                  <code>{device.registeredBy}</code>
                  <small>
                    Зарегистрировано: {new Date(device.registeredAt).toLocaleString("ru-RU")}
                  </small>
                  <small>
                    Последняя проверка: {device.lastSeenAt
                      ? new Date(device.lastSeenAt).toLocaleString("ru-RU")
                      : "—"}
                  </small>
                </td>
              </tr>
            ))}
            {trustedDevices.length === 0 && (
              <tr>
                <td colSpan={5}>Доверенные устройства ещё не зарегистрированы.</td>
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

      {mode === "admin" && (
        <>
          <h3>Аппаратные токены</h3>
          <p>
            Реестр содержит только токены, регистрация которых была завершена в
            PAM. Подключённый, но ещё не зарегистрированный токен владельца в
            PAM не имеет. Записи со статусами «Заменён» и «Отозван» сохраняются
            как история прежних привязок.
          </p>
          <ScrollableTable
            ariaLabel="Реестр аппаратных токенов"
            resetKey={`${tokenPages.currentPage}:${tokens.length}`}
          >
            <table>
              <thead>
                <tr>
                  <th>Владелец</th>
                  <th>Устройство</th>
                  <th>Статус</th>
                  <th>Сертификат</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {tokenPages.pageRows.map((item) => {
                  const pendingAction = tokenActions.find(
                    (action) =>
                      action.tokenId === item.id && action.status === "PENDING",
                  );
                  return (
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
                    <td>
                      <div className="table-action-group">
                        {pendingAction ? (
                          <button
                            type="button"
                            className="secondary table-action"
                            disabled={loading}
                            onClick={() => void cancelTokenAction(pendingAction)}
                          >
                            Отменить заявку на{" "}
                            {pendingAction.action === "SUSPEND"
                              ? "приостановление"
                              : "отзыв"}
                          </button>
                        ) : item.status === "SUSPENDED" ? (
                          <button
                            type="button"
                            disabled={loading}
                            onClick={() =>
                              void mutate(
                                `/admin/token-enrollments/tokens/${item.id}/restore`,
                                {},
                                "Токен восстановлен",
                              )
                            }
                          >
                            Восстановить
                          </button>
                        ) : (
                          !["UNBOUND", "REVOKED", "REPLACED"].includes(
                            item.status,
                          ) && (
                            <button
                              type="button"
                              className="secondary table-action"
                              disabled={loading}
                              onClick={() =>
                                void createTokenAction(item, "SUSPEND")
                              }
                            >
                              Запросить приостановление
                            </button>
                          )
                        )}
                        {!pendingAction && !["UNBOUND", "REVOKED", "REPLACED"].includes(
                          item.status,
                        ) && (
                          <button
                            type="button"
                            className="danger table-action"
                            disabled={loading}
                            onClick={() =>
                              window.confirm(
                                "Отправить согласующему заявку на окончательный отзыв токена?",
                              ) &&
                              void createTokenAction(item, "REVOKE")
                            }
                          >
                            Запросить отзыв
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                  );
                })}
                {tokens.length === 0 && (
                  <tr>
                    <td colSpan={5}>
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
    </RootElement>
  );
}
