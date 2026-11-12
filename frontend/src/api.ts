export type ApiErrorFactory = (status: number, payload: unknown) => Error;

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const csrfTokenPromises = new Map<string, Promise<string>>();

function defaultError(status: number, payload: unknown): Error {
  if (payload && typeof payload === "object" && "message" in payload) {
    const message = (payload as { message?: string | string[] }).message;
    if (Array.isArray(message)) return new Error(message.join("; "));
    if (typeof message === "string" && message) return new Error(message);
  }
  return new Error(`HTTP ${status}`);
}

export async function requestJson<T>(
  baseUrl: string,
  path: string,
  init: RequestInit = {},
  createError: ApiErrorFactory = defaultError,
): Promise<T> {
  let response: Response;
  try {
    response = await csrfFetch(`${baseUrl}${path}`, {
      ...init,
      cache: "no-store",
      credentials: "include",
      headers: {
        Accept: "application/json",
        ...(init.body ? { "Content-Type": "application/json" } : {}),
        ...init.headers,
      },
    });
  } catch {
    throw new Error(
      "Не удалось связаться с сервером Password Manager. Проверьте сеть и доступность сервера проекта.",
    );
  }
  const text = await response.text();
  let payload: unknown;
  if (text) {
    try {
      payload = JSON.parse(text) as unknown;
    } catch {
      payload = text;
    }
  }
  if (!response.ok) throw createError(response.status, payload);
  return payload as T;
}

export async function csrfFetch(
  input: RequestInfo | URL,
  init: RequestInit = {},
): Promise<Response> {
  const method = (
    init.method ?? (input instanceof Request ? input.method : "GET")
  ).toUpperCase();
  if (SAFE_METHODS.has(method)) return fetch(input, init);

  const targetUrl = new URL(
    input instanceof Request ? input.url : String(input),
    window.location.href,
  );
  const csrfToken = await getCsrfToken(targetUrl.origin);
  const headers = new Headers(init.headers);
  headers.set("X-CSRF-Token", csrfToken);

  let response = await fetch(input, {
    ...init,
    credentials: init.credentials ?? "include",
    headers,
  });

  if (
    response.status === 403 &&
    response.headers.get("X-CSRF-Error") === "invalid-token"
  ) {
    csrfTokenPromises.delete(targetUrl.origin);
    headers.set("X-CSRF-Token", await getCsrfToken(targetUrl.origin));
    response = await fetch(input, {
      ...init,
      credentials: init.credentials ?? "include",
      headers,
    });
  }

  return response;
}

async function getCsrfToken(origin: string): Promise<string> {
  const existing = csrfTokenPromises.get(origin);
  if (existing) return existing;

  const pending = fetch(`${origin}/csrf-token`, {
    method: "GET",
    cache: "no-store",
    credentials: "include",
    headers: { Accept: "application/json" },
  })
    .then(async (response) => {
      const payload = (await response.json().catch(() => ({}))) as {
        csrfToken?: string;
      };
      if (!response.ok || !payload.csrfToken) {
        throw new Error("Не удалось получить CSRF-токен");
      }
      return payload.csrfToken;
    })
    .catch((error: unknown) => {
      csrfTokenPromises.delete(origin);
      throw error;
    });

  csrfTokenPromises.set(origin, pending);
  return pending;
}
