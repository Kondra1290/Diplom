import { Buffer } from 'node:buffer';
import type { Client } from 'pg';
import type {
  Client as SshClient,
  ClientChannel as SshClientChannel,
} from 'ssh2';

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
}

export interface SshSessionState {
  kind: 'ssh-client';
  client: SshClient;
  shell?: SshClientChannel;
  username: string;
  serverHost: string;
  serverPort: number;
}

export interface MailSessionState {
  kind: 'mail-client';
  provider: 'microsoft';
  mailbox: string;
  displayName: string;
  accessToken: Buffer;
  refreshToken: Buffer;
  accessTokenExpiresAt: number;
}

export type TargetSessionState =
  | StaticContentSessionState
  | GrafanaCookieSessionState
  | DemoCookieSessionState
  | FormCookieSessionState
  | PostgresSessionState
  | SshSessionState
  | MailSessionState;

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

  if (state.kind === 'ssh-client') {
    state.shell?.end();
    state.shell?.destroy();
    state.client.end();
    return;
  }

  if (state.kind === 'mail-client') {
    state.accessToken.fill(0);
    state.refreshToken.fill(0);
    state.accessTokenExpiresAt = 0;
    return;
  }

  state.response.body.fill(0);
}
