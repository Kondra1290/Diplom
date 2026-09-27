import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { ScrollableTable, TablePagination } from "./TablePagination";
import { usePaginatedRows } from "./useTablePagination";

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
  expiresAt: string;
  requestedValidityDays: number;
  decidedBy: string | null;
  station: { id: string; name: string } | null;
  manufacturer: string | null;
  model: string | null;
  deviceSerial: string | null;
  tokenId: string | null;
  failureMessage: string | null;
}

interface EnrollmentStation {
  id: string;
  name: string;
  certificateSerial: string;
  active: boolean;
  createdBy: string;
  administratorUsername: string;
  registeredIpAddress: string | null;
  createdAt: string;
}

type StationRequestStatus =
  | "PENDING_APPROVAL"
  | "APPROVED"
  | "REJECTED"
  | "BOOTSTRAP_READY"
  | "CSR_RECEIVED"
  | "CERTIFICATE_ISSUED"
  | "ACTIVE"
  | "CANCELLED"
  | "EXPIRED"
  | "FAILED";

interface EnrollmentStationRequest {
  id: string;
  name: string;
  hostName: string;
  description: string | null;
  status: StationRequestStatus;
  requestedBy: string;
  administratorUsername: string;
  requestedAt: string;
  expiresAt: string;
  requestedValidityDays: number;
  decidedBy: string | null;
  bootstrapExpiresAt: string | null;
  certificateSerial: string | null;
  certificateNotAfter: string | null;
  stationId: string | null;
  failureMessage: string | null;
}

interface StationBootstrapSecret {
  request: EnrollmentStationRequest;
  bootstrapCode: string;
  bootstrapExpiresAt: string;
  bootstrapUrl: string;
}

interface HardwareToken {
  id: string;
  ownerUsername: string;
  manufacturer: string;
  model: string;
  deviceSerial: string | null;
  assuranceLevel: string;
  status: "FIRST_USE_PENDING" | "ACTIVE" | "SUSPENDED" | "REVOKED" | "REPLACED";
  certificateNotAfter: string;
}

type StationAndTokenRegistryRow =
  | {
      key: string;
      kind: "station-request";
      item: EnrollmentStationRequest;
    }
  | {
      key: string;
      kind: "hardware-token";
      item: HardwareToken;
    };

export interface EnrollmentUserOption {
  username: string;
  displayName: string;
}

interface Props {
  apiUrl: string;
  mode: "admin" | "approver";
  currentUsername?: string;
  users?: EnrollmentUserOption[];
  embedded?: boolean;
}

const STATUS_LABELS: Record<EnrollmentStatus, string> = {
  PENDING_APPROVAL: "Ожидает согласования",
  APPROVED: "Одобрена",
  REJECTED: "Отклонена",
  READY_FOR_ENROLLMENT: "Станция допущена на 10 минут",
  CSR_RECEIVED: "CSR принят",
  CERTIFICATE_ISSUED: "Сертификат выпущен, проверяется ключ",
  FIRST_USE_PENDING: "Ожидает первого входа владельца",
  ACTIVE: "Активна",
  CANCELLED: "Отменена",
  EXPIRED: "Истекла",
  FAILED: "Ошибка",
};

const STATION_STATUS_LABELS: Record<StationRequestStatus, string> = {
  PENDING_APPROVAL: "Ожидает согласования",
  APPROVED: "Одобрена",
  REJECTED: "Отклонена",
  BOOTSTRAP_READY: "Код выдан, ожидается агент",
  CSR_RECEIVED: "CSR обрабатывается",
  CERTIFICATE_ISSUED: "Проверяется локальный ключ",
  ACTIVE: "Станция активна",
  CANCELLED: "Отменена",
  EXPIRED: "Истекла",
  FAILED: "Ошибка",
};

const HARDWARE_TOKEN_STATUS_LABELS: Record<HardwareToken["status"], string> = {
  FIRST_USE_PENDING: "Ожидает первого входа",
  ACTIVE: "Активен",
  SUSPENDED: "Приостановлен",
  REVOKED: "Отозван",
  REPLACED: "Заменён",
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
  currentUsername,
  users = [],
  embedded = false,
}: Props) {
  const [requests, setRequests] = useState<EnrollmentRequest[]>([]);
  const [stations, setStations] = useState<EnrollmentStation[]>([]);
  const [stationRequests, setStationRequests] = useState<
    EnrollmentStationRequest[]
  >([]);
  const [tokens, setTokens] = useState<HardwareToken[]>([]);
  const [username, setUsername] = useState("");
  const [operation, setOperation] = useState<"NEW" | "REENROLL" | "REPLACE">(
    "NEW",
  );
  const [validityDays, setValidityDays] = useState(365);
  const [stationName, setStationName] = useState("pam-enrollment-station-02");
  const [stationHostName, setStationHostName] = useState("");
  const [stationAdministratorUsername, setStationAdministratorUsername] =
    useState("admin2");
  const [stationDescription, setStationDescription] = useState("");
  const [stationValidityDays, setStationValidityDays] = useState(365);
  const [bootstrapSecret, setBootstrapSecret] =
    useState<StationBootstrapSecret>();
  const [selectedStations, setSelectedStations] = useState<
    Record<string, string>
  >({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string>();
  const [message, setMessage] = useState<string>();
  const [showStationRequests, setShowStationRequests] = useState(true);
  const [showHardwareTokens, setShowHardwareTokens] = useState(true);
  const requestPages = usePaginatedRows(requests);
  const stationAndTokenRows = useMemo<StationAndTokenRegistryRow[]>(
    () => [
      ...(showStationRequests
        ? stationRequests.map((item) => ({
            key: `station-request:${item.id}`,
            kind: "station-request" as const,
            item,
          }))
        : []),
      ...(mode === "admin" && showHardwareTokens
        ? tokens.map((item) => ({
            key: `hardware-token:${item.id}`,
            kind: "hardware-token" as const,
            item,
          }))
        : []),
    ],
    [mode, showHardwareTokens, showStationRequests, stationRequests, tokens],
  );
  const stationAndTokenPages = usePaginatedRows(stationAndTokenRows);

  const endpoint =
    mode === "admin"
      ? "/admin/token-enrollments"
      : "/approver/token-enrollments";

  const request = useCallback(
    async <T,>(path: string, init?: RequestInit): Promise<T> => {
      const response = await fetch(`${apiUrl}${path}`, {
        ...init,
        cache: "no-store",
        credentials: "include",
        headers: {
          Accept: "application/json",
          ...(init?.body ? { "Content-Type": "application/json" } : {}),
          ...init?.headers,
        },
      });
      const payload = (await response.json().catch(() => undefined)) as unknown;
      if (!response.ok)
        throw new Error(normalizeError(payload, `HTTP ${response.status}`));
      return payload as T;
    },
    [apiUrl],
  );

  const refresh = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true);
      try {
        const [requestResult, stationRequestResult] = await Promise.allSettled([
          request<EnrollmentRequest[]>(endpoint),
          request<EnrollmentStationRequest[]>(`${endpoint}/station-requests`),
        ]);
        const refreshErrors: string[] = [];

        if (requestResult.status === "fulfilled") {
          setRequests(requestResult.value);
        } else {
          refreshErrors.push(
            requestResult.reason instanceof Error
              ? requestResult.reason.message
              : "Не удалось загрузить заявки регистрации токенов",
          );
        }

        if (stationRequestResult.status === "fulfilled") {
          setStationRequests(stationRequestResult.value);
        } else {
          refreshErrors.push(
            stationRequestResult.reason instanceof Error
              ? stationRequestResult.reason.message
              : "Не удалось загрузить заявки Enrollment Station",
          );
        }

        if (mode === "admin") {
          const [stationResult, tokenResult] = await Promise.allSettled([
            request<EnrollmentStation[]>("/admin/token-enrollments/stations"),
            request<HardwareToken[]>("/admin/token-enrollments/tokens"),
          ]);

          if (stationResult.status === "fulfilled") {
            setStations(stationResult.value);
          } else {
            refreshErrors.push(
              stationResult.reason instanceof Error
                ? stationResult.reason.message
                : "Не удалось загрузить доверенные станции",
            );
          }

          if (tokenResult.status === "fulfilled") {
            setTokens(tokenResult.value);
          } else {
            refreshErrors.push(
              tokenResult.reason instanceof Error
                ? tokenResult.reason.message
                : "Не удалось загрузить реестр аппаратных токенов",
            );
          }
        }

        setError(
          refreshErrors.length > 0 ? refreshErrors.join("; ") : undefined,
        );
      } catch (refreshError) {
        setError(
          refreshError instanceof Error
            ? refreshError.message
            : "Не удалось загрузить регистрацию токенов",
        );
      } finally {
        if (!quiet) setLoading(false);
      }
    },
    [endpoint, mode, request],
  );

  useEffect(() => {
    const initialLoad = window.setTimeout(() => void refresh(), 0);
    const timer = window.setInterval(() => void refresh(true), 10_000);
    return () => {
      window.clearTimeout(initialLoad);
      window.clearInterval(timer);
    };
  }, [refresh]);

  const activeStations = useMemo(
    () =>
      stations.filter(
        (station) =>
          station.active &&
          station.administratorUsername.toLowerCase() ===
            currentUsername?.toLowerCase(),
      ),
    [currentUsername, stations],
  );

  async function mutate(path: string, body?: object, success?: string) {
    setLoading(true);
    setMessage(undefined);
    setError(undefined);
    try {
      await request(path, {
        method: "POST",
        body: body ? JSON.stringify(body) : undefined,
      });
      if (success) setMessage(success);
      await refresh(true);
    } catch (mutationError) {
      setError(
        mutationError instanceof Error
          ? mutationError.message
          : "Операция не выполнена",
      );
    } finally {
      setLoading(false);
    }
  }

  async function createEnrollment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!username) return;
    await mutate(
      "/admin/token-enrollments",
      { username, operation, validityDays },
      "Заявка отправлена согласующему. После одобрения назначьте её доверенной станции.",
    );
  }

  async function createStationRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await mutate(
      "/admin/token-enrollments/station-requests",
      {
        name: stationName,
        hostName: stationHostName,
        administratorUsername: stationAdministratorUsername,
        description: stationDescription || undefined,
        validityDays: stationValidityDays,
      },
      "Заявка на добавление станции отправлена согласующему.",
    );
  }

  async function issueStationBootstrap(item: EnrollmentStationRequest) {
    setLoading(true);
    setMessage(undefined);
    setError(undefined);
    setBootstrapSecret(undefined);
    try {
      const secret = await request<StationBootstrapSecret>(
        `/admin/token-enrollments/station-requests/${item.id}/bootstrap`,
        { method: "POST" },
      );
      setBootstrapSecret(secret);
      setMessage(
        "Одноразовый код создан. Скопируйте его сейчас: повторно он не отображается.",
      );
      await refresh(true);
    } catch (bootstrapError) {
      setError(
        bootstrapError instanceof Error
          ? bootstrapError.message
          : "Не удалось создать одноразовый код",
      );
    } finally {
      setLoading(false);
    }
  }

  function stationFor(requestId: string): string {
    return selectedStations[requestId] ?? activeStations[0]?.id ?? "";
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
          <p className="eyebrow">Аппаратная аутентификация</p>
          <h2>
            {mode === "admin"
              ? "Регистрация и привязка аппаратных токенов"
              : "Согласование регистрации аппаратных токенов"}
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
      {mode === "approver" &&
        stationRequests.some(
          (item) => item.status === "PENDING_APPROVAL",
        ) && (
          <p className="certificate-feedback station-request-notice" role="status">
            Заявки Enrollment Station ожидают решения: {" "}
            {
              stationRequests.filter(
                (item) => item.status === "PENDING_APPROVAL",
              ).length
            }
            . {" "}
            <a href="#station-and-token-registry">Перейти к заявкам</a>
          </p>
        )}

      {mode === "admin" && (
        <div className="token-enrollment-forms">
          <form className="token-enrollment-card" onSubmit={createEnrollment}>
            <h3>Новая заявка</h3>
            <label>
              Пользователь
              <select
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                required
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
                onChange={(event) =>
                  setOperation(event.target.value as typeof operation)
                }
              >
                <option value="NEW">Новый токен</option>
                <option value="REENROLL">Повторная регистрация</option>
                <option value="REPLACE">Замена токена</option>
              </select>
            </label>
            <label>
              Срок сертификата, дней
              <input
                type="number"
                min={1}
                max={825}
                value={validityDays}
                onChange={(event) =>
                  setValidityDays(Number(event.target.value))
                }
                required
              />
            </label>
            <button type="submit" disabled={loading || !username}>
              Отправить на согласование
            </button>
          </form>

          <form
            className="token-enrollment-card"
            onSubmit={createStationRequest}
          >
            <h3>Новая удалённая Enrollment Station</h3>
            <label>
              Системное имя станции
              <input
                value={stationName}
                onChange={(event) => setStationName(event.target.value)}
                pattern="pam-enrollment-station-[A-Za-z0-9][A-Za-z0-9._-]*"
                minLength={3}
                maxLength={128}
                required
              />
            </label>
            <label>
              Имя компьютера
              <input
                value={stationHostName}
                onChange={(event) => setStationHostName(event.target.value)}
                placeholder="SECURE-WS-02 или secure-ws-02.corp.test"
                required
              />
            </label>
            <label>
              Закреплённый администратор
              <select
                value={stationAdministratorUsername}
                onChange={(event) =>
                  setStationAdministratorUsername(event.target.value)
                }
                required
              >
                <option value="">Выберите администратора</option>
                {users.map((user) => (
                  <option key={user.username} value={user.username}>
                    {user.displayName} ({user.username})
                  </option>
                ))}
                {!users.some(
                  (user) => user.username === stationAdministratorUsername,
                ) && (
                  <option value={stationAdministratorUsername}>
                    {stationAdministratorUsername}
                  </option>
                )}
              </select>
            </label>
            <label>
              Описание
              <input
                value={stationDescription}
                onChange={(event) => setStationDescription(event.target.value)}
                maxLength={500}
                placeholder="Расположение и назначение"
              />
            </label>
            <label>
              Срок сертификата, дней
              <input
                type="number"
                min={30}
                max={825}
                value={stationValidityDays}
                onChange={(event) =>
                  setStationValidityDays(Number(event.target.value))
                }
                required
              />
            </label>
            <button type="submit" disabled={loading}>
              Отправить станцию на согласование
            </button>
          </form>
        </div>
      )}

      <div className="token-request-list">
      <h3>Заявки регистрации</h3>
      <ScrollableTable
        className={`audit-table-wrapper${mode === "approver" ? " approval-token-table-wrap" : ""}`}
        ariaLabel="Заявки регистрации аппаратных токенов"
        resetKey={`${mode}:${requestPages.currentPage}:${requests.length}`}
      >
        <table>
          <thead>
            <tr>
              <th>Создана</th>
              <th>Пользователь</th>
              <th>Операция</th>
              <th>Статус</th>
              <th>Согласующий</th>
              <th>Станция / действие</th>
            </tr>
          </thead>
          <tbody>
            {requestPages.pageRows.map((item) => (
              <tr key={item.id}>
                <td>{new Date(item.requestedAt).toLocaleString("ru-RU")}</td>
                <td>
                  <code>{item.username}</code>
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
                <td>{item.decidedBy ?? "—"}</td>
                <td>
                  {mode === "approver" &&
                    item.status === "PENDING_APPROVAL" && (
                      <div className="table-action-group">
                        <button
                          type="button"
                          className="table-action"
                          disabled={loading}
                          onClick={() =>
                            void mutate(
                              `/approver/token-enrollments/${item.id}/approve`,
                              {},
                              "Заявка одобрена",
                            )
                          }
                        >
                          Одобрить
                        </button>
                        <button
                          type="button"
                          className="secondary table-action"
                          disabled={loading}
                          onClick={() =>
                            void mutate(
                              `/approver/token-enrollments/${item.id}/reject`,
                              {},
                              "Заявка отклонена",
                            )
                          }
                        >
                          Отклонить
                        </button>
                      </div>
                    )}
                  {mode === "admin" && item.status === "APPROVED" && (
                    <div className="token-station-assignment">
                      <select
                        value={stationFor(item.id)}
                        onChange={(event) =>
                          setSelectedStations((current) => ({
                            ...current,
                            [item.id]: event.target.value,
                          }))
                        }
                        disabled={activeStations.length === 0}
                      >
                        {activeStations.length === 0 && (
                          <option value="">Нет активной станции</option>
                        )}
                        {activeStations.map((station) => (
                          <option key={station.id} value={station.id}>
                            {station.name}
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        className="table-action"
                        disabled={loading || !stationFor(item.id)}
                        onClick={() =>
                          void mutate(
                            `/admin/token-enrollments/${item.id}/authorize-station`,
                            { stationId: stationFor(item.id) },
                            "Станция допущена. Запустите Enrollment Agent в течение 10 минут.",
                          )
                        }
                      >
                        Начать регистрацию
                      </button>
                    </div>
                  )}
                  {mode === "admin" &&
                    item.status === "READY_FOR_ENROLLMENT" && (
                      <span>{item.station?.name ?? "Назначена"}</span>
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
                            `/admin/token-enrollments/${item.id}/cancel`,
                            {},
                            "Заявка отменена",
                          )
                        }
                      >
                        Отменить
                      </button>
                    )}
                  {((mode === "approver" &&
                    item.status !== "PENDING_APPROVAL") ||
                    (mode === "admin" &&
                      ![
                        "PENDING_APPROVAL",
                        "APPROVED",
                        "READY_FOR_ENROLLMENT",
                      ].includes(item.status))) &&
                    "—"}
                </td>
              </tr>
            ))}
            {requests.length === 0 && (
              <tr>
                <td colSpan={6}>Заявок нет.</td>
              </tr>
            )}
          </tbody>
        </table>
      </ScrollableTable>
      <TablePagination
        ariaLabel="Страницы заявок регистрации аппаратных токенов"
        currentPage={requestPages.currentPage}
        pageCount={requestPages.pageCount}
        onPageChange={requestPages.setPage}
      />
      </div>

      <div className="station-token-registry">
      <h3 id="station-and-token-registry">
        Enrollment Station и аппаратные токены
      </h3>

      {mode === "admin" && (
        <fieldset className="registry-type-filters">
          <legend>Показывать в списке</legend>
          <label>
            <input
              type="checkbox"
              checked={showStationRequests}
              onChange={(event) => {
                setShowStationRequests(event.target.checked);
                stationAndTokenPages.setPage(0);
              }}
            />
            Заявки на создание Enrollment Station
          </label>
          <label>
            <input
              type="checkbox"
              checked={showHardwareTokens}
              onChange={(event) => {
                setShowHardwareTokens(event.target.checked);
                stationAndTokenPages.setPage(0);
              }}
            />
            Аппаратные токены
          </label>
        </fieldset>
      )}

      {mode === "admin" && bootstrapSecret && (
        <div className="station-bootstrap-secret" role="status">
          <strong>Одноразовые данные регистрации</strong>
          <p>
            Показываются только сейчас. Код истекает{" "}
            {new Date(bootstrapSecret.bootstrapExpiresAt).toLocaleString(
              "ru-RU",
            )}
            .
          </p>
          <dl>
            <dt>Bootstrap URL</dt>
            <dd>
              <code>{bootstrapSecret.bootstrapUrl}</code>
            </dd>
            <dt>ID заявки</dt>
            <dd>
              <code>{bootstrapSecret.request.id}</code>
            </dd>
            <dt>Одноразовый код</dt>
            <dd>
              <code>{bootstrapSecret.bootstrapCode}</code>
            </dd>
          </dl>
          <pre>{`powershell.exe -ExecutionPolicy Bypass -File .\\operations\\register-enrollment-station.ps1 -ApiUrl "${bootstrapSecret.bootstrapUrl}" -RequestId "${bootstrapSecret.request.id}" -StationName "${bootstrapSecret.request.name}"`}</pre>
          <button
            type="button"
            className="secondary"
            onClick={() => setBootstrapSecret(undefined)}
          >
            Скрыть код
          </button>
        </div>
      )}

      <ScrollableTable
        className={`audit-table-wrapper${mode === "approver" ? " approval-token-table-wrap" : ""}`}
        ariaLabel="Заявки Enrollment Station и реестр аппаратных токенов"
        resetKey={`${mode}:${showStationRequests}:${showHardwareTokens}:${stationAndTokenPages.currentPage}:${stationAndTokenRows.length}`}
      >
        <table>
          <thead>
            <tr>
              <th>Тип записи</th>
              <th>Объект</th>
              <th>Компьютер / устройство</th>
              <th>Статус</th>
              <th>Сертификат / решение</th>
              <th>Действие</th>
            </tr>
          </thead>
          <tbody>
            {stationAndTokenPages.pageRows.map((row) =>
              row.kind === "station-request" ? (
                <tr key={row.key}>
                  <td>
                    <span className="registry-entry-kind station">
                      Заявка станции
                    </span>
                  </td>
                  <td>
                    <code>{row.item.name}</code>
                    <small>
                      Создана: {new Date(row.item.requestedAt).toLocaleString("ru-RU")}
                    </small>
                    {row.item.description && <small>{row.item.description}</small>}
                  </td>
                  <td>{row.item.hostName}</td>
                  <td>
                    <span
                      className={`approval-status approval-status-${row.item.status.toLowerCase()}`}
                    >
                      {STATION_STATUS_LABELS[row.item.status]}
                    </span>
                    {row.item.failureMessage && (
                      <small>{row.item.failureMessage}</small>
                    )}
                  </td>
                  <td>
                    {row.item.decidedBy ? (
                      <span>Согласовал: {row.item.decidedBy}</span>
                    ) : (
                      "—"
                    )}
                    {row.item.certificateSerial && (
                      <small>
                        Сертификат: <code>{row.item.certificateSerial}</code>
                      </small>
                    )}
                    <small>
                      Администратор: <code>{row.item.administratorUsername}</code>
                    </small>
                  </td>
                  <td>
                    <div className="table-action-group">
                      {mode === "approver" &&
                        row.item.status === "PENDING_APPROVAL" && (
                          <>
                            <button
                              type="button"
                              className="table-action"
                              disabled={loading}
                              onClick={() =>
                                void mutate(
                                  `/approver/token-enrollments/station-requests/${row.item.id}/approve`,
                                  {},
                                  "Enrollment Station одобрена",
                                )
                              }
                            >
                              Одобрить
                            </button>
                            <button
                              type="button"
                              className="secondary table-action"
                              disabled={loading}
                              onClick={() =>
                                void mutate(
                                  `/approver/token-enrollments/station-requests/${row.item.id}/reject`,
                                  {},
                                  "Enrollment Station отклонена",
                                )
                              }
                            >
                              Отклонить
                            </button>
                          </>
                        )}
                      {mode === "admin" &&
                        ["APPROVED", "BOOTSTRAP_READY"].includes(
                          row.item.status,
                        ) && (
                          <button
                            type="button"
                            className="table-action"
                            disabled={loading}
                            onClick={() =>
                              void issueStationBootstrap(row.item)
                            }
                          >
                            {row.item.status === "BOOTSTRAP_READY"
                              ? "Перевыпустить код"
                              : "Получить код"}
                          </button>
                        )}
                      {mode === "admin" &&
                        [
                          "PENDING_APPROVAL",
                          "APPROVED",
                          "BOOTSTRAP_READY",
                          "CSR_RECEIVED",
                          "CERTIFICATE_ISSUED",
                        ].includes(row.item.status) && (
                          <button
                            type="button"
                            className="secondary table-action"
                            disabled={loading}
                            onClick={() =>
                              void mutate(
                                `/admin/token-enrollments/station-requests/${row.item.id}/cancel`,
                                {},
                                "Регистрация станции отменена",
                              )
                            }
                          >
                            Отменить
                          </button>
                        )}
                      {((mode === "approver" &&
                        row.item.status !== "PENDING_APPROVAL") ||
                        (mode === "admin" &&
                          ![
                            "PENDING_APPROVAL",
                            "APPROVED",
                            "BOOTSTRAP_READY",
                            "CSR_RECEIVED",
                            "CERTIFICATE_ISSUED",
                          ].includes(row.item.status))) &&
                        "—"}
                    </div>
                  </td>
                </tr>
              ) : (
                <tr key={row.key}>
                  <td>
                    <span className="registry-entry-kind hardware-token">
                      Аппаратный токен
                    </span>
                  </td>
                  <td>
                    Владелец: <code>{row.item.ownerUsername}</code>
                  </td>
                  <td>
                    {row.item.manufacturer} {row.item.model}
                    <small>Серийный номер: {row.item.deviceSerial ?? "—"}</small>
                  </td>
                  <td>
                    <span
                      className={`approval-status approval-status-${row.item.status.toLowerCase()}`}
                    >
                      {HARDWARE_TOKEN_STATUS_LABELS[row.item.status]}
                    </span>
                  </td>
                  <td>
                    Действует до
                    <small>
                      {new Date(row.item.certificateNotAfter).toLocaleString(
                        "ru-RU",
                      )}
                    </small>
                  </td>
                  <td>
                    <div className="table-action-group">
                      {row.item.status === "SUSPENDED" ? (
                        <button
                          type="button"
                          className="table-action"
                          disabled={loading}
                          onClick={() =>
                            void mutate(
                              `/admin/token-enrollments/tokens/${row.item.id}/restore`,
                              {},
                              "Токен восстановлен",
                            )
                          }
                        >
                          Восстановить
                        </button>
                      ) : !["REVOKED", "REPLACED"].includes(
                          row.item.status,
                        ) ? (
                        <button
                          type="button"
                          className="secondary table-action"
                          disabled={loading}
                          onClick={() =>
                            void mutate(
                              `/admin/token-enrollments/tokens/${row.item.id}/suspend`,
                              {},
                              "Токен приостановлен",
                            )
                          }
                        >
                          Приостановить
                        </button>
                      ) : null}
                      {!["REVOKED", "REPLACED"].includes(row.item.status) && (
                        <button
                          type="button"
                          className="danger table-action"
                          disabled={loading}
                          onClick={() =>
                            window.confirm("Окончательно отозвать токен?") &&
                            void mutate(
                              `/admin/token-enrollments/tokens/${row.item.id}/revoke`,
                              {},
                              "Токен отозван",
                            )
                          }
                        >
                          Отозвать
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ),
            )}
            {stationAndTokenRows.length === 0 && (
              <tr>
                <td colSpan={6}>
                  {!showStationRequests && !showHardwareTokens
                    ? "Выберите хотя бы один тип записей."
                    : "По выбранным фильтрам записей нет."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </ScrollableTable>
      <TablePagination
        ariaLabel="Страницы заявок Enrollment Station и аппаратных токенов"
        currentPage={stationAndTokenPages.currentPage}
        pageCount={stationAndTokenPages.pageCount}
        onPageChange={stationAndTokenPages.setPage}
      />
      </div>

      {mode === "admin" && (
        <>
          <h3>Доверенные станции</h3>
          <div className="audit-table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Название</th>
                  <th>Серийный номер</th>
                  <th>Статус</th>
                  <th>Администратор</th>
                  <th>Адрес станции</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {stations.map((station) => (
                  <tr key={station.id}>
                    <td>{station.name}</td>
                    <td>
                      <code>{station.certificateSerial}</code>
                    </td>
                    <td>{station.active ? "Активна" : "Отключена"}</td>
                    <td>
                      <code>{station.administratorUsername}</code>
                    </td>
                    <td>{station.registeredIpAddress ?? "—"}</td>
                    <td>
                      {station.active &&
                      station.administratorUsername.toLowerCase() ===
                        currentUsername?.toLowerCase() ? (
                        <button
                          type="button"
                          className="secondary table-action"
                          disabled={loading}
                          onClick={() =>
                            void mutate(
                              `/admin/token-enrollments/stations/${station.id}/disable`,
                              {},
                              "Станция отключена",
                            )
                          }
                        >
                          Отключить
                        </button>
                      ) : station.active ? (
                        "Закреплена за другим администратором"
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
                {stations.length === 0 && (
                  <tr>
                    <td colSpan={6}>Станции не зарегистрированы.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

        </>
      )}
    </RootElement>
  );
}
