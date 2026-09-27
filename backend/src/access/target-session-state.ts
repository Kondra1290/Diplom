import { Buffer } from 'node:buffer';
import type { Client } from 'pg';

export interface ProxiedResourceResponse {
  body: Buffer;
  contentType: string;
}

export interface StaticContentSessionState {
  kind: 'static-content';
  response: ProxiedResourceResponse;
}

export interface GrafanaCookieSessionState {
  kind: 'grafana-cookie';
  cookie: Buffer;
}

export interface DemoCookieSessionState {
  kind: 'demo-cookie';
  cookie: Buffer;
}

export interface FormCookieSessionState {
  kind: 'form-cookie';
  cookie: Buffer;
}

export interface PostgresSessionState {
  kind: 'postgres-client';
  client: Client;
  databaseRole: string;
  accessMode: 'read_only' | 'read_write';
  serverHost?: string;
  serverPort?: number;
  databaseName?: string;
  jitLeaseId?: string;
}

export type TargetSessionState =
  | StaticContentSessionState
  | GrafanaCookieSessionState
  | DemoCookieSessionState
  | FormCookieSessionState
  | PostgresSessionState;

export async function disposeTargetSessionState(
  state: TargetSessionState | undefined,
): Promise<void> {
  if (!state) {
    return;
  }

  if (
    state.kind === 'grafana-cookie' ||
    state.kind === 'demo-cookie' ||
    state.kind === 'form-cookie'
  ) {
    state.cookie.fill(0);
    return;
  }

  if (state.kind === 'postgres-client') {
    const parameters = (
      state.client as Client & {
        connectionParameters: { password?: string | null };
      }
    ).connectionParameters;
    parameters.password = null;
    await state.client.end().catch(() => undefined);
    return;
  }

  state.response.body.fill(0);
}
