import { requestJson } from "./api";
import type { ErrorResponse } from "./app-model";

const CONFIGURED_API_URL = (
  import.meta.env.VITE_API_URL ?? "https://localhost:3000"
).replace(/\/+$/, "");

export const FRONTEND_URL = (
  import.meta.env.VITE_FRONTEND_URL ?? "https://localhost:5173"
).replace(/\/+$/, "");

export const ADMIN_API_URL = (() => {
  const url = new URL(CONFIGURED_API_URL);
  if (url.hostname === "localhost") {
    url.hostname = "127.0.0.1";
  }
  return url.toString().replace(/\/+$/, "");
})();

const initialNormalizedPath =
  window.location.pathname.replace(/\/+$/, "") || "/";

if (
  initialNormalizedPath === "/admin" ||
  initialNormalizedPath === "/approver"
) {
  window.location.replace(`${ADMIN_API_URL}/ldap/login`);
}

const isBackendHostedConsole = [
  "/ldap/admin-console",
  "/ldap/approver-console",
  "/ldap/access-console",
].includes(initialNormalizedPath);

const TRUSTED_SESSION_EXPIRED_REASON = "trusted-session-expired";

export const API_URL = isBackendHostedConsole
  ? window.location.origin
  : initialNormalizedPath === "/admin"
    ? ADMIN_API_URL
    : CONFIGURED_API_URL;

export class HttpRequestError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "HttpRequestError";
    this.status = status;
  }
}

export function redirectAfterAuthenticationFailure(status: number): boolean {
  if (status !== 401 || !isBackendHostedConsole) return false;

  const target = new URL(FRONTEND_URL);
  target.pathname = "/";
  target.search = "";
  target.hash = "";
  target.searchParams.set("reason", TRUSTED_SESSION_EXPIRED_REASON);
  window.location.replace(target.toString());
  return true;
}

export function readErrorMessage(
  status: number,
  payload: ErrorResponse,
): string {
  if (status === 401) {
    if (isBackendHostedConsole) {
      return "Сессия доверенного рабочего места завершена. Выполняется переход на повторный вход.";
    }
    return "Клиентский сертификат не предъявлен или не прошёл проверку.";
  }

  if (status === 403) {
    return "Доступ к выбранному ресурсу запрещён.";
  }

  if (status === 503) {
    if (Array.isArray(payload.message)) {
      return payload.message.join(" ");
    }

    return payload.message ?? "Сервис временно недоступен.";
  }

  if (Array.isArray(payload.message)) {
    return payload.message.join(" ");
  }

  return payload.message ?? `Ошибка HTTP ${status}.`;
}

function createRequestError(status: number, payload: unknown): HttpRequestError {
  redirectAfterAuthenticationFailure(status);
  return new HttpRequestError(
    status,
    readErrorMessage(status, payload as ErrorResponse),
  );
}

export function getJson<T>(path: string): Promise<T> {
  return requestJson<T>(
    API_URL,
    path,
    {},
    createRequestError,
  );
}

export function postJson<T>(path: string, body: unknown): Promise<T> {
  return requestJson<T>(
    API_URL,
    path,
    {
      method: "POST",
      body: JSON.stringify(body),
    },
    createRequestError,
  );
}

export function patchJson<T>(path: string, body: unknown): Promise<T> {
  return requestJson<T>(
    API_URL,
    path,
    {
      method: "PATCH",
      body: JSON.stringify(body),
    },
    createRequestError,
  );
}

export async function deleteRequest(path: string): Promise<void> {
  await requestJson<void>(
    API_URL,
    path,
    { method: "DELETE" },
    createRequestError,
  );
}
