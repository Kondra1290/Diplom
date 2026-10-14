import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";

import { ScrollableTable, TablePagination } from "./TablePagination";
import { requestJson } from "./api";
import type { EnrollmentUserOption } from "./TokenEnrollmentPanels";
import { usePaginatedRows } from "./useTablePagination";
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

interface TestRebindRequest {
  id: string;
  username: string;
  status: EnrollmentStatus;
  requestedAt: string;
  failureMessage: string | null;
  testRebindSourceOwner: string | null;
  testRebindSourceCertificateSerial: string | null;
}

interface HardwareToken {
  id: string;
  ownerUsername: string;
  deviceSerial: string | null;
  status:
    | "FIRST_USE_PENDING"
    | "ACTIVE"
    | "SUSPENDED"
    | "UNBOUND"
    | "REVOKED"
    | "REPLACED";
}

interface TestRebindConfiguration {
  enabled: boolean;
  configuredAdministratorTokens: Array<{
    ownerUsername: string;
    certificateSerial: string;
  }>;
}

interface Props {
  apiUrl: string;
  currentUsername: string;
  users: EnrollmentUserOption[];
  onAvailabilityChange?: (enabled: boolean) => void;
  embedded?: boolean;
}

const STATUS_LABELS: Record<EnrollmentStatus, string> = {
  PENDING_APPROVAL: "Ожидает согласования",
  APPROVED: "Одобрена",
  REJECTED: "Отклонена",
  READY_FOR_ENROLLMENT: "Одноразовый файл скачан",
  CSR_RECEIVED: "Запрос на сертификат принят",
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

export function TestTokenRebindPanel({
  apiUrl,
  currentUsername,
  users,
  onAvailabilityChange,
  embedded = false,
}: Props) {
  const [configuration, setConfiguration] = useState<TestRebindConfiguration>({
    enabled: false,
    configuredAdministratorTokens: [],
  });
  const [requests, setRequests] = useState<TestRebindRequest[]>([]);
  const [tokens, setTokens] = useState<HardwareToken[]>([]);
  const [source, setSource] = useState("");
  const [sourceDeviceSerial, setSourceDeviceSerial] = useState("");
  const [targetUsername, setTargetUsername] = useState("");
  const [validityDays, setValidityDays] = useState(365);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string>();
  const [message, setMessage] = useState<string>();

  useEffect(() => {
    onAvailabilityChange?.(configuration.enabled);
  }, [configuration.enabled, onAvailabilityChange]);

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
        const rebindConfiguration = await request<TestRebindConfiguration>(
          "/admin/token-enrollments/test-rebind/configuration",
        );
        setConfiguration(rebindConfiguration);
        if (!rebindConfiguration.enabled) {
          setRequests([]);
          setTokens([]);
          setError(undefined);
          return;
        }
        const [requestRows, tokenRows] = await Promise.all([
          request<TestRebindRequest[]>("/admin/token-enrollments"),
          request<HardwareToken[]>("/admin/token-enrollments/tokens"),
        ]);
        setRequests(
          requestRows.filter((item) => item.testRebindSourceCertificateSerial),
        );
        setTokens(tokenRows);
        setError(undefined);
      } catch (caught) {
        setError(
          caught instanceof Error
            ? caught.message
            : "Не удалось загрузить тестовую перепривязку токенов",
        );
      } finally {
        if (!quiet) setLoading(false);
      }
    },
    [request],
  );

  useVisibilityPolling(() => refresh(true), 10_000, true, true);

  const selectedConfiguredSource = source.startsWith("configured:");
  const selectedRegisteredSource = tokens.find((item) => item.id === source);
  const selectedSourceOwner = selectedConfiguredSource
    ? configuration.configuredAdministratorTokens.find(
        (item) => `configured:${item.certificateSerial}` === source,
      )?.ownerUsername
    : selectedRegisteredSource?.ownerUsername;
  const requestPages = usePaginatedRows(requests);
  const availableTargets = useMemo(
    () =>
      selectedRegisteredSource?.status === "FIRST_USE_PENDING"
        ? users.filter((user) => user.username === selectedSourceOwner)
        : users,
    [selectedRegisteredSource?.status, selectedSourceOwner, users],
  );

  async function createTestRebind(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!source || !targetUsername) return;
    const configuredPrefix = "configured:";
    const configuredSource = source.startsWith(configuredPrefix)
      ? source.slice(configuredPrefix.length)
      : undefined;
    const enrollmentDeviceSerial = configuredSource
      ? sourceDeviceSerial.trim()
      : (tokens.find((item) => item.id === source)?.deviceSerial ?? "");
    if (!/^[A-Za-z0-9._:-]{3,128}$/.test(enrollmentDeviceSerial)) {
      setError("Для выбранного токена отсутствует корректный серийный номер");
      return;
    }
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      const response = await fetch(
        `${apiUrl}/admin/token-enrollments/test-rebind/download-script`,
        {
          method: "POST",
          cache: "no-store",
          credentials: "include",
          headers: {
            Accept: "text/plain",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            username: targetUsername,
            validityDays,
            ...(configuredSource
              ? {
                  sourceConfiguredCertificateSerial: configuredSource,
                  sourceDeviceSerial,
                }
              : { sourceTokenId: source }),
          }),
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
      link.download = `Тестовая-перепривязка-${targetUsername}.cmd`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(downloadUrl);
      setMessage(
        `Одноразовый файл перепривязки скачан. Запустите .\\Тестовая-перепривязка-${targetUsername}.cmd; исходная привязка изменится только после проверки нового ключа.`,
      );
      await refresh(true);
    } catch (caught) {
      setError(
        caught instanceof Error
          ? caught.message
          : "Не удалось подготовить тестовую перепривязку",
      );
    } finally {
      setLoading(false);
    }
  }

  async function cancel(item: TestRebindRequest) {
    if (
      !window.confirm("Отменить эту тестовую перепривязку и начать заново?")
    ) {
      return;
    }
    setLoading(true);
    setError(undefined);
    setMessage(undefined);
    try {
      await request(`/admin/token-enrollments/${item.id}/cancel`, {
        method: "POST",
      });
      setMessage("Незавершённая перепривязка отменена. Можно создать новую.");
      await refresh(true);
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "Отмена не выполнена",
      );
    } finally {
      setLoading(false);
    }
  }

  if (!configuration.enabled) return null;

  const RootElement = embedded ? "div" : "section";

  return (
    <RootElement
      className={
        embedded
          ? "client-authentication-mode-content token-enrollment-panel"
          : "admin-panel token-enrollment-panel"
      }
      id={embedded ? undefined : "test-token-rebind"}
    >
      <div className="audit-heading">
        <div>
          <p className="eyebrow">Изолированный режим разработки</p>
          <h2>Тестовая перепривязка аппаратного токена</h2>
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
        Раздел доступен только при специальном запуске проекта. После успешной
        проверки ключа аппаратный токен назначается новому владельцу и
        становится его основным способом входа. Действующий программный
        сертификат нового владельца убирается из обычного выбора браузера.
        Старый аппаратный сертификат прежнего владельца заменяется, поскольку
        физический токен передаётся другому пользователю.
      </p>
      {error && <p className="certificate-feedback error-text">{error}</p>}
      {message && (
        <p className="certificate-feedback success-text">{message}</p>
      )}

      <form
        className="admin-form compact-form"
        onSubmit={(event) => void createTestRebind(event)}
      >
        <label>
          Исходный токен
          <select
            required
            value={source}
            onChange={(event) => {
              setSource(event.target.value);
              setSourceDeviceSerial("");
              setTargetUsername("");
            }}
          >
            <option value="">Выберите активный токен</option>
            {tokens
              .filter((item) =>
                ["ACTIVE", "FIRST_USE_PENDING"].includes(item.status),
              )
              .map((item) => (
                <option key={item.id} value={item.id}>
                  {item.ownerUsername} — {item.deviceSerial ?? item.id}
                  {item.status === "FIRST_USE_PENDING"
                    ? " — перевыпуск до первого входа"
                    : ""}
                </option>
              ))}
            {configuration.configuredAdministratorTokens.map((item) => (
              <option
                key={item.certificateSerial}
                value={`configured:${item.certificateSerial}`}
              >
                {item.ownerUsername} — разрешённый сертификат …
                {item.certificateSerial.slice(-8)}
              </option>
            ))}
          </select>
        </label>
        {selectedConfiguredSource && (
          <label>
            Заводской серийный номер Рутокена
            <input
              required
              pattern="[A-Za-z0-9._:-]{3,128}"
              placeholder="Например, 985947052"
              value={sourceDeviceSerial}
              onChange={(event) => setSourceDeviceSerial(event.target.value)}
            />
            <small>
              Укажите номер устройства из Панели управления Рутокен. Не вводите
              имя контейнера вида bfe130f4-…
            </small>
          </label>
        )}
        <label>
          Новый владелец или текущий для перевыпуска
          <select
            required
            value={targetUsername}
            onChange={(event) => setTargetUsername(event.target.value)}
          >
            <option value="">Выберите пользователя</option>
            {availableTargets.map((user) => (
              <option key={user.username} value={user.username}>
                {user.displayName} ({user.username})
                {user.username === selectedSourceOwner
                  ? " — перевыпустить сертификат"
                  : ""}
              </option>
            ))}
          </select>
        </label>
        <label>
          Срок, дней
          <input
            type="number"
            min={1}
            max={825}
            value={validityDays}
            onChange={(event) => setValidityDays(Number(event.target.value))}
          />
        </label>
        <button
          type="submit"
          disabled={
            loading ||
            !source ||
            !targetUsername ||
            (selectedConfiguredSource && !sourceDeviceSerial)
          }
        >
          Начать перепривязку
        </button>
      </form>

      {selectedSourceOwner === currentUsername && (
        <p className="certificate-feedback">
          Выбран токен текущего администратора. После перепривязки для него
          будет использоваться его демонстрационный программный сертификат, а
          Рутокен перейдёт выбранному пользователю.
        </p>
      )}

      <h3>Тестовые заявки</h3>
      <ScrollableTable
        ariaLabel="Тестовые заявки перепривязки токенов"
        resetKey={`${requestPages.currentPage}:${requests.length}`}
      >
        <table>
          <thead>
            <tr>
              <th>Перепривязка</th>
              <th>Статус</th>
              <th>Создана</th>
              <th>Действие</th>
            </tr>
          </thead>
          <tbody>
            {requestPages.pageRows.map((item) => (
              <tr key={item.id}>
                <td>
                  <code>
                    {item.testRebindSourceOwner} → {item.username}
                  </code>
                  <small>Заявка: {item.id}</small>
                </td>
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
                  {[
                    "PENDING_APPROVAL",
                    "APPROVED",
                    "READY_FOR_ENROLLMENT",
                  ].includes(item.status) ? (
                    <button
                      type="button"
                      className="secondary table-action"
                      disabled={loading}
                      onClick={() => void cancel(item)}
                    >
                      Отменить
                    </button>
                  ) : (
                    "—"
                  )}
                </td>
              </tr>
            ))}
            {requests.length === 0 && (
              <tr>
                <td colSpan={4}>Тестовых заявок нет.</td>
              </tr>
            )}
          </tbody>
        </table>
      </ScrollableTable>
      <TablePagination
        ariaLabel="Страницы тестовых заявок перепривязки токенов"
        currentPage={requestPages.currentPage}
        pageCount={requestPages.pageCount}
        onPageChange={requestPages.setPage}
      />
    </RootElement>
  );
}
