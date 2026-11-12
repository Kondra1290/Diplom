import { useCallback, useEffect, useState } from "react";

import { requestJson } from "./api";
import { ScrollableTable, TablePagination } from "./TablePagination";
import { usePaginatedRows } from "./useTablePagination";
import type {
  DiagnosticsSummary,
  OperationalHealthStatus,
  ResourceHealthSummary,
} from "./app-model";

interface SystemDiagnosticsPanelProps {
  apiUrl: string;
}

const STATUS_LABELS: Record<OperationalHealthStatus | "UNAVAILABLE", string> = {
  UNKNOWN: "Ещё не проверен",
  HEALTHY: "Доступен",
  DEGRADED: "Нестабилен",
  UNREACHABLE: "Нет соединения",
  TIMEOUT: "Тайм-аут",
  TLS_FAILED: "Ошибка TLS",
  AUTH_FAILED: "Отказ аутентификации",
  CONFIGURATION_ERROR: "Ошибка конфигурации",
  DISABLED: "Отключён",
  UNAVAILABLE: "Недоступен",
};

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString("ru-RU") : "—";
}

function formatLatency(value: number | null): string {
  return value === null ? "—" : `${value} мс`;
}

function statusClass(status: string): string {
  return status === "HEALTHY"
    ? "diagnostic-status-ok"
    : ["UNKNOWN", "DISABLED"].includes(status)
      ? "diagnostic-status-unknown"
      : "diagnostic-status-failed";
}

export function SystemDiagnosticsPanel({ apiUrl }: SystemDiagnosticsPanelProps) {
  const [summary, setSummary] = useState<DiagnosticsSummary | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [checkingResource, setCheckingResource] = useState<string | null>(null);
  const componentPages = usePaginatedRows(summary?.components ?? []);
  const resourcePages = usePaginatedRows(summary?.resources ?? []);

  const load = useCallback(
    async (refresh = false) => {
      setLoading(true);
      setError("");
      try {
        const result = await requestJson<DiagnosticsSummary>(
          apiUrl,
          refresh
            ? "/operations/diagnostics/refresh"
            : "/operations/diagnostics",
          refresh ? { method: "POST" } : {},
        );
        setSummary(result);
      } catch (loadError) {
        setError(
          loadError instanceof Error
            ? loadError.message
            : "Не удалось загрузить диагностику",
        );
      } finally {
        setLoading(false);
      }
    },
    [apiUrl],
  );

  useEffect(() => {
    const initialTimer = window.setTimeout(() => void load(), 0);
    const timer = window.setInterval(() => void load(), 30_000);
    return () => {
      window.clearTimeout(initialTimer);
      window.clearInterval(timer);
    };
  }, [load]);

  async function checkResource(resource: ResourceHealthSummary): Promise<void> {
    setCheckingResource(resource.resourceCode);
    setError("");
    try {
      const updated = await requestJson<ResourceHealthSummary>(
        apiUrl,
        `/operations/diagnostics/resources/${encodeURIComponent(resource.resourceCode)}/check`,
        { method: "POST" },
      );
      setSummary((current) =>
        current
          ? {
              ...current,
              checkedAt: new Date().toISOString(),
              resources: current.resources.map((item) =>
                item.resourceCode === updated.resourceCode ? updated : item,
              ),
            }
          : current,
      );
    } catch (checkError) {
      setError(
        checkError instanceof Error
          ? checkError.message
          : "Не удалось проверить ресурс",
      );
    } finally {
      setCheckingResource(null);
    }
  }

  return (
    <section className="admin-panel diagnostics-panel" id="system-diagnostics">
      <div className="audit-heading">
        <div>
          <h2>Состояние системы и ресурсов</h2>
        </div>
        <button
          type="button"
          className="secondary"
          disabled={loading || checkingResource !== null}
          onClick={() => void load(true)}
        >
          {loading ? "Проверяем…" : "Проверить всё"}
        </button>
      </div>

      {error && <p className="error-message" role="alert">{error}</p>}
      {summary && (
        <>
          <p className="diagnostics-summary">
            Общее состояние:{" "}
            <span className={`diagnostic-status ${statusClass(summary.status)}`}>
              {summary.status === "HEALTHY" ? "Штатно" : "Есть сбои"}
            </span>{" "}
            <small>сводка на {formatDate(summary.checkedAt)}</small>
          </p>

          <h3>Службы проекта</h3>
          <ScrollableTable
            className="audit-table-wrap diagnostics-table-wrap"
            ariaLabel="Службы проекта"
            resetKey={`${componentPages.currentPage}:${summary.components.length}`}
          >
            <table>
              <thead><tr><th>Компонент</th><th>Статус</th><th>Отклик</th><th>Проверен</th><th>Подробности</th></tr></thead>
              <tbody>
                {componentPages.pageRows.map((component) => (
                  <tr key={component.code}>
                    <td><strong>{component.name}</strong><small>{component.code}</small></td>
                    <td><span className={`diagnostic-status ${statusClass(component.status)}`}>{STATUS_LABELS[component.status]}</span></td>
                    <td>{formatLatency(component.latencyMs)}</td>
                    <td>{formatDate(component.checkedAt)}</td>
                    <td>{component.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы служб проекта"
            currentPage={componentPages.currentPage}
            pageCount={componentPages.pageCount}
            onPageChange={componentPages.setPage}
          />

          <h3>Целевые ресурсы</h3>
          <ScrollableTable
            className="audit-table-wrap diagnostics-table-wrap"
            ariaLabel="Целевые ресурсы"
            resetKey={`${resourcePages.currentPage}:${summary.resources.length}`}
          >
            <table>
              <thead><tr><th>Ресурс</th><th>Статус</th><th>Адрес / коннектор</th><th>Диагностика</th><th>Время</th><th>Действие</th></tr></thead>
              <tbody>
                {resourcePages.pageRows.map((resource) => (
                  <tr key={resource.resourceCode}>
                    <td><strong>{resource.resourceName}</strong><small>{resource.resourceCode}</small></td>
                    <td><span className={`diagnostic-status ${statusClass(resource.status)}`}>{STATUS_LABELS[resource.status]}</span><small>сбоев подряд: {resource.consecutiveFailures}</small></td>
                    <td><code>{resource.targetUrl ?? "не задан"}</code><small>{resource.connectorType}</small></td>
                    <td>{resource.message}{resource.failureCode && <small>код: {resource.failureCode}</small>}</td>
                    <td>{formatLatency(resource.latencyMs)}<small>проверен: {formatDate(resource.checkedAt)}</small><small>последний успех: {formatDate(resource.lastSuccessAt)}</small></td>
                    <td><button type="button" className="secondary" disabled={loading || checkingResource !== null} onClick={() => void checkResource(resource)}>{checkingResource === resource.resourceCode ? "Проверка…" : "Проверить"}</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollableTable>
          <TablePagination
            ariaLabel="Страницы целевых ресурсов"
            currentPage={resourcePages.currentPage}
            pageCount={resourcePages.pageCount}
            onPageChange={resourcePages.setPage}
          />
        </>
      )}
    </section>
  );
}
