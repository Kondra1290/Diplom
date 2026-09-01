import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";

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
  createdAt: string;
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

export interface EnrollmentUserOption {
  username: string;
  displayName: string;
}

interface Props {
  apiUrl: string;
  mode: "admin" | "approver";
  users?: EnrollmentUserOption[];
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

function normalizeError(payload: unknown, fallback: string): string {
  if (payload && typeof payload === "object" && "message" in payload) {
    const message = (payload as { message?: string | string[] }).message;
    if (Array.isArray(message)) return message.join("; ");
    if (typeof message === "string" && message) return message;
  }
  return fallback;
}

export function TokenEnrollmentPanels({ apiUrl, mode, users = [] }: Props) {
  const [requests, setRequests] = useState<EnrollmentRequest[]>([]);
  const [stations, setStations] = useState<EnrollmentStation[]>([]);
  const [tokens, setTokens] = useState<HardwareToken[]>([]);
  const [username, setUsername] = useState("");
  const [operation, setOperation] = useState<"NEW" | "REENROLL" | "REPLACE">("NEW");
  const [validityDays, setValidityDays] = useState(365);
  const [stationName, setStationName] = useState("Рабочее место admin1");
  const [stationSerial, setStationSerial] = useState("");
  const [selectedStations, setSelectedStations] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string>();
  const [message, setMessage] = useState<string>();

  const endpoint = mode === "admin" ? "/admin/token-enrollments" : "/approver/token-enrollments";

  const request = useCallback(async <T,>(path: string, init?: RequestInit): Promise<T> => {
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
    const payload = await response.json().catch(() => undefined) as unknown;
    if (!response.ok) throw new Error(normalizeError(payload, `HTTP ${response.status}`));
    return payload as T;
  }, [apiUrl]);

  const refresh = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    try {
      const requestRows = await request<EnrollmentRequest[]>(endpoint);
      setRequests(requestRows);
      if (mode === "admin") {
        const [stationRows, tokenRows] = await Promise.all([
          request<EnrollmentStation[]>("/admin/token-enrollments/stations"),
          request<HardwareToken[]>("/admin/token-enrollments/tokens"),
        ]);
        setStations(stationRows);
        setTokens(tokenRows);
      }
      setError(undefined);
    } catch (refreshError) {
      setError(refreshError instanceof Error ? refreshError.message : "Не удалось загрузить регистрацию токенов");
    } finally {
      if (!quiet) setLoading(false);
    }
  }, [endpoint, mode, request]);

  useEffect(() => {
    const initialLoad = window.setTimeout(() => void refresh(), 0);
    const timer = window.setInterval(() => void refresh(true), 10_000);
    return () => {
      window.clearTimeout(initialLoad);
      window.clearInterval(timer);
    };
  }, [refresh]);

  const activeStations = useMemo(() => stations.filter((station) => station.active), [stations]);

  async function mutate(path: string, body?: object, success?: string) {
    setLoading(true);
    setMessage(undefined);
    setError(undefined);
    try {
      await request(path, { method: "POST", body: body ? JSON.stringify(body) : undefined });
      if (success) setMessage(success);
      await refresh(true);
    } catch (mutationError) {
      setError(mutationError instanceof Error ? mutationError.message : "Операция не выполнена");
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

  async function registerStation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await mutate(
      "/admin/token-enrollments/stations",
      { name: stationName, certificateSerial: stationSerial },
      "Enrollment Station зарегистрирована на рабочем месте администратора.",
    );
    setStationSerial("");
  }

  function stationFor(requestId: string): string {
    return selectedStations[requestId] ?? activeStations[0]?.id ?? "";
  }

  return (
    <section className="admin-panel token-enrollment-panel" id="hardware-tokens">
      <div className="audit-heading">
        <div>
          <p className="eyebrow">Аппаратная аутентификация</p>
          <h2>{mode === "admin" ? "Регистрация и привязка токенов" : "Согласование регистрации токенов"}</h2>
          <p className="section-explanation">
            {mode === "admin"
              ? "Enrollment Station работает на этом же компьютере. После отдельного согласования backend выдаёт ей внутреннее разрешение на 10 минут; ручной одноразовый код не используется."
              : "Согласующий принимает или отклоняет заявку. Он не регистрирует станцию, не видит PIN и не получает закрытый ключ токена."}
          </p>
        </div>
        <button type="button" className="secondary" disabled={loading} onClick={() => void refresh()}>
          Обновить
        </button>
      </div>

      {error && <p className="certificate-feedback error-text">{error}</p>}
      {message && <p className="certificate-feedback success-text">{message}</p>}

      {mode === "admin" && (
        <div className="token-enrollment-forms">
          <form className="token-enrollment-card" onSubmit={createEnrollment}>
            <h3>Новая заявка</h3>
            <label>
              Пользователь
              <select value={username} onChange={(event) => setUsername(event.target.value)} required>
                <option value="">Выберите пользователя</option>
                {users.map((user) => <option key={user.username} value={user.username}>{user.displayName} ({user.username})</option>)}
              </select>
            </label>
            <label>
              Операция
              <select value={operation} onChange={(event) => setOperation(event.target.value as typeof operation)}>
                <option value="NEW">Новый токен</option>
                <option value="REENROLL">Повторная регистрация</option>
                <option value="REPLACE">Замена токена</option>
              </select>
            </label>
            <label>
              Срок сертификата, дней
              <input type="number" min={1} max={825} value={validityDays} onChange={(event) => setValidityDays(Number(event.target.value))} required />
            </label>
            <button type="submit" disabled={loading || !username}>Отправить на согласование</button>
          </form>

          <form className="token-enrollment-card" onSubmit={registerStation}>
            <h3>Enrollment Station на рабочем месте admin1</h3>
            <label>
              Название
              <input value={stationName} onChange={(event) => setStationName(event.target.value)} minLength={3} maxLength={128} required />
            </label>
            <label>
              Серийный номер сертификата станции
              <input value={stationSerial} onChange={(event) => setStationSerial(event.target.value)} placeholder="Без пробелов или с двоеточиями" required />
            </label>
            <button type="submit" disabled={loading}>Зарегистрировать станцию</button>
          </form>
        </div>
      )}

      <h3>Заявки регистрации</h3>
      <div className="audit-table-wrapper">
        <table>
          <thead><tr><th>Создана</th><th>Пользователь</th><th>Операция</th><th>Статус</th><th>Согласующий</th><th>Станция / действие</th></tr></thead>
          <tbody>
            {requests.map((item) => (
              <tr key={item.id}>
                <td>{new Date(item.requestedAt).toLocaleString("ru-RU")}</td>
                <td><code>{item.username}</code></td>
                <td>{item.operation}</td>
                <td><span className={`approval-status approval-status-${item.status.toLowerCase()}`}>{STATUS_LABELS[item.status]}</span>{item.failureMessage && <small>{item.failureMessage}</small>}</td>
                <td>{item.decidedBy ?? "—"}</td>
                <td>
                  {mode === "approver" && item.status === "PENDING_APPROVAL" && (
                    <div className="table-action-group">
                      <button type="button" className="table-action" disabled={loading} onClick={() => void mutate(`/approver/token-enrollments/${item.id}/approve`, {}, "Заявка одобрена")}>Одобрить</button>
                      <button type="button" className="secondary table-action" disabled={loading} onClick={() => void mutate(`/approver/token-enrollments/${item.id}/reject`, {}, "Заявка отклонена")}>Отклонить</button>
                    </div>
                  )}
                  {mode === "admin" && item.status === "APPROVED" && (
                    <div className="token-station-assignment">
                      <select value={stationFor(item.id)} onChange={(event) => setSelectedStations((current) => ({ ...current, [item.id]: event.target.value }))} disabled={activeStations.length === 0}>
                        {activeStations.length === 0 && <option value="">Нет активной станции</option>}
                        {activeStations.map((station) => <option key={station.id} value={station.id}>{station.name}</option>)}
                      </select>
                      <button type="button" className="table-action" disabled={loading || !stationFor(item.id)} onClick={() => void mutate(`/admin/token-enrollments/${item.id}/authorize-station`, { stationId: stationFor(item.id) }, "Станция допущена. Запустите Enrollment Agent в течение 10 минут.")}>Начать регистрацию</button>
                    </div>
                  )}
                  {mode === "admin" && item.status === "READY_FOR_ENROLLMENT" && <span>{item.station?.name ?? "Назначена"}</span>}
                  {mode === "admin" && ["PENDING_APPROVAL", "APPROVED", "READY_FOR_ENROLLMENT"].includes(item.status) && (
                    <button type="button" className="secondary table-action" disabled={loading} onClick={() => void mutate(`/admin/token-enrollments/${item.id}/cancel`, {}, "Заявка отменена")}>Отменить</button>
                  )}
                  {((mode === "approver" && item.status !== "PENDING_APPROVAL") || (mode === "admin" && !["PENDING_APPROVAL", "APPROVED", "READY_FOR_ENROLLMENT"].includes(item.status))) && "—"}
                </td>
              </tr>
            ))}
            {requests.length === 0 && <tr><td colSpan={6}>Заявок нет.</td></tr>}
          </tbody>
        </table>
      </div>

      {mode === "admin" && (
        <>
          <h3>Доверенные станции</h3>
          <div className="audit-table-wrapper">
            <table><thead><tr><th>Название</th><th>Серийный номер</th><th>Статус</th><th>Создал</th><th>Действие</th></tr></thead><tbody>
              {stations.map((station) => <tr key={station.id}><td>{station.name}</td><td><code>{station.certificateSerial}</code></td><td>{station.active ? "Активна" : "Отключена"}</td><td>{station.createdBy}</td><td>{station.active ? <button type="button" className="secondary table-action" disabled={loading} onClick={() => void mutate(`/admin/token-enrollments/stations/${station.id}/disable`, {}, "Станция отключена")}>Отключить</button> : "—"}</td></tr>)}
              {stations.length === 0 && <tr><td colSpan={5}>Станции не зарегистрированы.</td></tr>}
            </tbody></table>
          </div>

          <h3>Привязанные токены</h3>
          <div className="audit-table-wrapper">
            <table><thead><tr><th>Пользователь</th><th>Устройство</th><th>Серийный номер</th><th>Статус</th><th>Сертификат до</th><th>Действие</th></tr></thead><tbody>
              {tokens.map((token) => <tr key={token.id}><td><code>{token.ownerUsername}</code></td><td>{token.manufacturer} {token.model}</td><td>{token.deviceSerial ?? "—"}</td><td>{token.status}</td><td>{new Date(token.certificateNotAfter).toLocaleString("ru-RU")}</td><td><div className="table-action-group">{token.status === "SUSPENDED" ? <button type="button" className="table-action" disabled={loading} onClick={() => void mutate(`/admin/token-enrollments/tokens/${token.id}/restore`, {}, "Токен восстановлен")}>Восстановить</button> : !["REVOKED", "REPLACED"].includes(token.status) ? <button type="button" className="secondary table-action" disabled={loading} onClick={() => void mutate(`/admin/token-enrollments/tokens/${token.id}/suspend`, {}, "Токен приостановлен")}>Приостановить</button> : null}{!["REVOKED", "REPLACED"].includes(token.status) && <button type="button" className="danger table-action" disabled={loading} onClick={() => window.confirm("Окончательно отозвать токен?") && void mutate(`/admin/token-enrollments/tokens/${token.id}/revoke`, {}, "Токен отозван")}>Отозвать</button>}</div></td></tr>)}
              {tokens.length === 0 && <tr><td colSpan={6}>Привязанных токенов нет.</td></tr>}
            </tbody></table>
          </div>
        </>
      )}
    </section>
  );
}
