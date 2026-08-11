import { Buffer } from 'node:buffer';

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

export type TargetSessionState =
  StaticContentSessionState | GrafanaCookieSessionState;

export function disposeTargetSessionState(
  state: TargetSessionState | undefined,
): void {
  if (!state) {
    return;
  }

  if (state.kind === 'grafana-cookie') {
    state.cookie.fill(0);
    return;
  }

  state.response.body.fill(0);
}
