export type ApiErrorFactory = (status: number, payload: unknown) => Error;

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
  const response = await fetch(`${baseUrl}${path}`, {
    ...init,
    cache: "no-store",
    credentials: "include",
    headers: {
      Accept: "application/json",
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...init.headers,
    },
  });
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
