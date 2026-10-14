import { useCallback, useEffect, useState } from "react";
import type { FormEventHandler } from "react";

import { TokenEnrollmentPanels } from "./TokenEnrollmentPanels";
import { TestTokenRebindPanel } from "./TestTokenRebindPanel";
import { requestJson } from "./api";
import { ScrollableTable, TablePagination } from "./TablePagination";
import { usePaginatedRows } from "./useTablePagination";
import { useVisibilityPolling } from "./useVisibilityPolling";
import type {
  ClientAuthenticationAdministrationMode,
  DemoCertificateRevocationSummary,
  LdapUserAdministrationSummary,
} from "./app-model";

interface ClientAuthenticationPanelProps {
  apiUrl: string;
  currentUsername: string;
  users: LdapUserAdministrationSummary[];
  mode: ClientAuthenticationAdministrationMode;
  setMode: (mode: ClientAuthenticationAdministrationMode) => void;
  isLoading: boolean;
  refreshRevocations: () => void;
  issueCertificate: FormEventHandler<HTMLFormElement>;
  certificateUsername: string;
  setCertificateUsername: (value: string) => void;
  certificateValidityDays: number;
  setCertificateValidityDays: (value: number) => void;
  certificatePfxPassword: string;
  setCertificatePfxPassword: (value: string) => void;
  certificatePfxPasswordAgain: string;
  setCertificatePfxPasswordAgain: (value: string) => void;
  error?: string;
  message?: string;
  revocations: DemoCertificateRevocationSummary[];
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
  endsAt: string;
  lastSuspendedAt: string | null;
  lastRestoredAt: string | null;
  status: "VALID" | "SUSPENDED" | "REVOKED";
  userExists: boolean;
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
  status: string;
  requestedAt: string;
  expiresAt: string;
  certificateSerial: string | null;
  failureMessage: string | null;
}

const BINDING_STATUS_LABELS: Record<
  ClientAuthenticationBinding["status"],
  string
> = {
  VALID: "Действителен",
  SUSPENDED: "Приостановлен",
  REVOKED: "Отозван",
};

function formatBindingDate(value: string | null): string {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "-";
  const pad = (part: number) => String(part).padStart(2, "0");
  return `${pad(date.getDate())}.${pad(date.getMonth() + 1)}.${date.getFullYear()} ${pad(date.getHours())}.${pad(date.getMinutes())}.${pad(date.getSeconds())}`;
}

function AuthenticationBindingsTable({
  eyebrow,
  title,
  rows,
  error,
  onRefresh,
}: {
  eyebrow: string;
  title: string;
  rows: ClientAuthenticationBinding[];
  error?: string;
  onRefresh: () => void;
}) {
  const pages = usePaginatedRows(rows);

  return (
    <div className="client-authentication-mode-content">
      <div className="audit-heading">
        <div>
          <p className="eyebrow">{eyebrow}</p>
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
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={7}>Записи не найдены.</td>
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
  mode: clientAuthenticationAdministrationMode,
  setMode: setClientAuthenticationAdministrationMode,
  isLoading: isCertificateActionLoading,
  refreshRevocations,
  issueCertificate,
  certificateUsername,
  setCertificateUsername,
  certificateValidityDays,
  setCertificateValidityDays,
  certificatePfxPassword,
  setCertificatePfxPassword,
  certificatePfxPasswordAgain,
  setCertificatePfxPasswordAgain,
  error: certificateError,
  message: certificateMessage,
  revocations,
  restoreCertificate,
  suspendCertificate,
  revokeCertificate,
}: ClientAuthenticationPanelProps) {
  const [testTokenRebindAvailable, setTestTokenRebindAvailable] =
    useState(false);
  const [currentBindings, setCurrentBindings] = useState<
    ClientAuthenticationBinding[]
  >([]);
  const [bindings, setBindings] = useState<ClientAuthenticationBinding[]>([]);
  const [bindingsError, setBindingsError] = useState<string>();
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

  const refreshAutomatedEnrollment = useCallback(async (quiet = false) => {
    try {
      const [devices, enrollments] = await Promise.all([
        requestJson<TrustedDeviceSummary[]>(API_URL, "/admin/trusted-devices"),
        requestJson<SoftwareCertificateEnrollmentSummary[]>(
          API_URL,
          "/admin/software-certificate-enrollments",
        ),
      ]);
      setTrustedDevices(
        devices.filter(
          (device) =>
            device.status === "ACTIVE" &&
            device.platform === "WINDOWS" &&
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
  }, [API_URL]);

  useVisibilityPolling(
    () => refreshAutomatedEnrollment(true),
    10_000,
    clientAuthenticationAdministrationMode === "SOFTWARE_DEMO",
    true,
  );

  async function downloadAutomatedCertificateInstaller() {
    setAutomatedLoading(true);
    setAutomatedError(undefined);
    setAutomatedMessage(undefined);
    try {
      const response = await fetch(
        `${API_URL}/admin/software-certificate-enrollments/download-script`,
        {
          method: "POST",
          credentials: "include",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: automatedUsername,
            trustedDeviceId: automatedDeviceId,
            validityDays: automatedValidityDays,
          }),
        },
      );
      if (!response.ok) {
        const payload = (await response.json()) as {
          message?: string | string[];
        };
        throw new Error(
          Array.isArray(payload.message)
            ? payload.message.join("; ")
            : payload.message || `HTTP ${response.status}`,
        );
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `Установка-сертификата-${automatedUsername}.cmd`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setAutomatedMessage(
        "Одноразовый файл скачан. Передайте его выбранному пользователю; файл запускается одной командой и удаляет себя после выполнения.",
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

  useEffect(() => {
    let active = true;
    void requestJson<{ enabled: boolean }>(
      API_URL,
      "/admin/token-enrollments/test-rebind/configuration",
    )
      .then((configuration) => {
        if (!active) return;
        setTestTokenRebindAvailable(configuration.enabled);
        if (
          !configuration.enabled &&
          clientAuthenticationAdministrationMode === "TEST_TOKEN_REBIND"
        ) {
          setClientAuthenticationAdministrationMode("HARDWARE_TOKEN");
        }
      })
      .catch(() => {
        if (active) setTestTokenRebindAvailable(false);
      });
    return () => {
      active = false;
    };
  }, [
    API_URL,
    clientAuthenticationAdministrationMode,
    setClientAuthenticationAdministrationMode,
  ]);

  return (
    <section className="admin-panel" id="client-authentication-administration">
      <div className="client-authentication-selector">
        <div>
          <p className="eyebrow">
            {testTokenRebindAvailable
              ? "Основной, дополнительный и тестовый режимы"
              : "Основной и дополнительный режимы"}
          </p>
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
            <option value="HARDWARE_TOKEN">
              Основной: аппаратные токены
            </option>
            <option value="SOFTWARE_DEMO">
              Дополнительный демо: программные сертификаты
            </option>
            {testTokenRebindAvailable && (
              <option value="TEST_TOKEN_REBIND">
                Тестовая перепривязка токена
              </option>
            )}
          </select>
        </label>
      </div>

      <AuthenticationBindingsTable
        eyebrow="Текущее состояние"
        title="Актуальные сертификаты и токены пользователей"
        rows={currentBindings}
        error={bindingsError}
        onRefresh={() => void refreshBindings(false)}
      />

      <AuthenticationBindingsTable
        eyebrow="История привязок"
        title="История сертификатов и аппаратных токенов пользователей"
        rows={bindings}
        onRefresh={() => void refreshBindings(false)}
      />

      {clientAuthenticationAdministrationMode === "HARDWARE_TOKEN" ? (
        <TokenEnrollmentPanels
          apiUrl={API_URL}
          mode="admin"
          users={adminUsers.map((user) => ({
            username: user.username,
            displayName: user.displayName,
          }))}
          embedded
        />
      ) : clientAuthenticationAdministrationMode === "TEST_TOKEN_REBIND" ? (
        <TestTokenRebindPanel
          apiUrl={API_URL}
          currentUsername={currentUsername}
          users={adminUsers.map((user) => ({
            username: user.username,
            displayName: user.displayName,
          }))}
          onAvailabilityChange={setTestTokenRebindAvailable}
          embedded
        />
      ) : (
        <div
          className="client-authentication-mode-content"
          id="demo-certificate-revocations"
        >
          <div className="audit-heading">
            <div>
              <p className="eyebrow">Только демонстрационный режим диплома</p>
              <h2>Локальный отзыв программных сертификатов</h2>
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

          <div className="client-authentication-mode-content">
            <div className="audit-heading">
              <div>
                <p className="eyebrow">В разработке · дополнительный способ</p>
                <h3>Автоматическая установка на доверенное рабочее место</h3>
                <p>
                  Создаёт одноразовый файл. Закрытый ключ формируется на рабочем
                  месте и не передаётся администратору или серверу.
                </p>
              </div>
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
                void downloadAutomatedCertificateInstaller();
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
                Доверенное рабочее место
                <select
                  value={automatedDeviceId}
                  onChange={(event) => setAutomatedDeviceId(event.target.value)}
                  required
                  disabled={automatedLoading}
                >
                  <option value="">Выберите устройство</option>
                  {trustedDevices.map((device) => (
                    <option key={device.id} value={device.id}>
                      {device.name} ({device.assuranceLevel})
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
                  automatedLoading ||
                  !automatedUsername ||
                  !automatedDeviceId
                }
              >
                Скачать одноразовый файл установки
              </button>
            </form>
            {trustedDevices.length === 0 && (
              <p className="certificate-feedback error-text">
                Нет активного доверенного Windows-устройства с TPM.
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

            <div className="audit-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Пользователь</th>
                    <th>Рабочее место</th>
                    <th>Состояние</th>
                    <th>Создано</th>
                    <th>Серийный номер</th>
                  </tr>
                </thead>
                <tbody>
                  {softwareEnrollments.map((item) => (
                    <tr key={item.id}>
                      <td><code>{item.username}</code></td>
                      <td>{item.trustedDeviceName}</td>
                      <td>
                        {item.status}
                        {item.failureMessage && <small>{item.failureMessage}</small>}
                      </td>
                      <td>{formatBindingDate(item.requestedAt)}</td>
                      <td><code>{item.certificateSerial ?? "-"}</code></td>
                    </tr>
                  ))}
                  {softwareEnrollments.length === 0 && (
                    <tr><td colSpan={5}>Заявки ещё не создавались.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="audit-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Программный демо-сертификат</th>
                  <th>Серийный номер</th>
                  <th>Статус</th>
                  <th>Действителен до</th>
                  <th>Действие</th>
                </tr>
              </thead>
              <tbody>
                {revocations.map((record) => (
                  <tr key={record.serialNumber}>
                    <td>
                      {record.commonName ?? "—"}
                      <br />
                      <small>SOFTWARE_DEMO · локальный отзыв</small>
                    </td>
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
                              record.commonName === currentUsername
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
                              record.commonName === currentUsername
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
                    <td colSpan={5}>
                      Демонстрационные программные сертификаты не найдены.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
