import { Buffer } from 'node:buffer';

import {
  BadGatewayException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import { AxiosResponse } from 'axios';

import { Resource } from '../resources/resource.entity';
import { CONNECTOR_CONTRACTS } from './resource-connector-contract';
import { SensitiveCredential } from './sensitive-credential';
import { GrafanaCookieSessionState } from './target-session-state';
import { TargetMtlsHttpService } from './target-mtls-http.service';

export interface GrafanaProxyRequest {
  method: string;
  path: string;
  query: string;
  headers: Record<string, string | string[] | undefined>;
  body: unknown;
}

export interface GrafanaProxyResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

@Injectable()
export class GrafanaConnectorService {
  constructor(private readonly targetHttpService: TargetMtlsHttpService) {}

  async createSession(
    resource: Resource,
    credentials: SensitiveCredential,
  ): Promise<GrafanaCookieSessionState> {
    const loginUrl = this.createTargetUrl(resource, 'login', '');
    let loginResponse: AxiosResponse<ArrayBuffer>;

    try {
      loginResponse = await credentials.withPlaintext(
        async (username, password) => {
          let serialized = JSON.stringify({ user: username, password });
          const requestBody = Buffer.from(serialized, 'utf8');
          serialized = '';

          try {
            return await this.targetHttpService.request<ArrayBuffer>(loginUrl, {
              method: 'POST',
              headers: {
                Accept: 'application/json',
                'Content-Type': 'application/json',
                'Content-Length': String(requestBody.length),
              },
              data: requestBody,
              responseType: 'arraybuffer',
              timeout: 10_000,
              maxContentLength: 1024 * 1024,
              maxBodyLength: 1024 * 1024,
              validateStatus: () => true,
            });
          } finally {
            requestBody.fill(0);
          }
        },
      );
    } catch {
      throw new ServiceUnavailableException(
        'Could not establish an mTLS connection to Grafana',
      );
    }

    if (loginResponse.status < 200 || loginResponse.status >= 300) {
      throw new BadGatewayException(
        `Grafana rejected target authentication (HTTP ${loginResponse.status})`,
      );
    }

    let cookie = this.extractSessionCookie(loginResponse);

    try {
      const verification = await this.requestWithCookie(resource, cookie, {
        method: 'GET',
        path: 'api/user',
        query: '',
        headers: { accept: 'application/json' },
        body: undefined,
      });

      if (verification.status < 200 || verification.status >= 300) {
        throw new BadGatewayException(
          `Grafana rejected the created session (HTTP ${verification.status})`,
        );
      }

      return {
        kind: 'grafana-cookie',
        cookie: Buffer.from(cookie, 'utf8'),
      };
    } finally {
      cookie = '';
    }
  }

  async rotateCredential(
    resource: Resource,
    current: SensitiveCredential,
    replacement: SensitiveCredential,
  ): Promise<void> {
    const currentSession = await this.createSession(resource, current);
    let cookie = currentSession.cookie.toString('utf8');
    let response: GrafanaProxyResponse;

    try {
      response = await current.withPlaintext(async (username, oldPassword) =>
        replacement.withPlaintext(async (replacementUsername, newPassword) => {
          if (replacementUsername !== username) {
            throw new BadGatewayException(
              'Credential rotation cannot change the Grafana username',
            );
          }

          let serialized = JSON.stringify({
            oldPassword,
            newPassword,
            confirmNew: newPassword,
          });
          const requestBody = Buffer.from(serialized, 'utf8');
          serialized = '';

          try {
            return await this.requestWithCookie(resource, cookie, {
              method: 'PUT',
              path: 'api/user/password',
              query: '',
              headers: {
                accept: 'application/json',
                'content-type': 'application/json',
              },
              body: requestBody,
            });
          } finally {
            requestBody.fill(0);
          }
        }),
      );
    } finally {
      currentSession.cookie.fill(0);
      cookie = '';
    }

    if (response.status < 200 || response.status >= 300) {
      response.body.fill(0);
      throw new BadGatewayException(
        `Grafana rejected credential rotation (HTTP ${response.status})`,
      );
    }
    response.body.fill(0);

    const verification = await this.createSession(resource, replacement);
    verification.cookie.fill(0);
  }

  async verifyCredential(
    resource: Resource,
    credential: SensitiveCredential,
  ): Promise<void> {
    const verification = await this.createSession(resource, credential);
    verification.cookie.fill(0);
  }

  async proxy(
    resource: Resource,
    session: GrafanaCookieSessionState,
    request: GrafanaProxyRequest,
  ): Promise<GrafanaProxyResponse> {
    let cookie = session.cookie.toString('utf8');

    try {
      return await this.requestWithCookie(resource, cookie, request);
    } finally {
      cookie = '';
    }
  }

  private async requestWithCookie(
    resource: Resource,
    cookie: string,
    request: GrafanaProxyRequest,
  ): Promise<GrafanaProxyResponse> {
    const method = request.method.toUpperCase();

    if (
      !CONNECTOR_CONTRACTS.grafana_basic_proxy.allowedMethods.includes(method)
    ) {
      throw new BadGatewayException('Grafana method is not allowed');
    }

    const targetUrl = this.createTargetUrl(
      resource,
      request.path,
      request.query,
    );
    const contentType = this.readHeader(request.headers, 'content-type');
    const data = this.createRequestBody(request.body, contentType);

    try {
      const response = await this.targetHttpService.request<ArrayBuffer>(
        targetUrl,
        {
          method,
          headers: {
            Cookie: cookie,
            Accept:
              this.readHeader(request.headers, 'accept') ??
              'text/html,application/json,text/plain,*/*;q=0.8',
            ...(contentType ? { 'Content-Type': contentType } : {}),
            ...(this.readHeader(request.headers, 'accept-language')
              ? {
                  'Accept-Language': this.readHeader(
                    request.headers,
                    'accept-language',
                  ),
                }
              : {}),
          },
          data,
          responseType: 'arraybuffer',
          timeout: 10_000,
          maxContentLength: 10 * 1024 * 1024,
          maxBodyLength: 1024 * 1024,
          validateStatus: () => true,
        },
      );

      if (response.status === 401 || response.status === 403) {
        throw new BadGatewayException(
          `Grafana rejected the target session (HTTP ${response.status})`,
        );
      }

      const headers: Record<string, string> = {};
      const responseContentType = this.readResponseHeader(
        response.headers,
        'content-type',
      );
      const contentDisposition = this.readResponseHeader(
        response.headers,
        'content-disposition',
      );
      const contentSecurityPolicy = this.readResponseHeader(
        response.headers,
        'content-security-policy',
      );
      const location = this.readResponseHeader(response.headers, 'location');

      if (responseContentType) {
        headers['Content-Type'] = responseContentType;
      }

      if (contentDisposition) {
        headers['Content-Disposition'] = contentDisposition;
      }

      if (contentSecurityPolicy) {
        headers['Content-Security-Policy'] = contentSecurityPolicy;
      }

      if (location) {
        const rewrittenLocation = this.rewriteLocation(
          location,
          new URL(resource.targetUrl ?? ''),
        );

        if (rewrittenLocation) {
          headers.Location = rewrittenLocation;
        }
      }

      return {
        status: response.status,
        headers,
        body: Buffer.from(response.data),
      };
    } catch (error: unknown) {
      if (error instanceof BadGatewayException) {
        throw error;
      }

      throw new ServiceUnavailableException(
        'Could not establish an mTLS connection to Grafana',
      );
    }
  }

  private createTargetUrl(
    resource: Resource,
    requestPath: string,
    query: string,
  ): URL {
    if (
      resource.connectorType !== 'grafana_basic_proxy' ||
      !resource.targetUrl
    ) {
      throw new ServiceUnavailableException(
        'The resource is not configured with a Grafana connector',
      );
    }

    let baseUrl: URL;

    try {
      baseUrl = new URL(resource.targetUrl);
    } catch {
      throw new ServiceUnavailableException('Grafana target URL is invalid');
    }

    this.targetHttpService.validateTarget(baseUrl);

    const safeSegments = requestPath
      .split('/')
      .filter(Boolean)
      .map((segment) => {
        let decoded: string;

        try {
          decoded = decodeURIComponent(segment);
        } catch {
          throw new ServiceUnavailableException('Grafana path is malformed');
        }

        if (
          decoded === '.' ||
          decoded === '..' ||
          decoded.includes('/') ||
          decoded.includes('\\')
        ) {
          throw new ServiceUnavailableException('Grafana path is unsafe');
        }

        return encodeURIComponent(decoded);
      });
    const basePath = baseUrl.pathname.endsWith('/')
      ? baseUrl.pathname
      : `${baseUrl.pathname}/`;

    baseUrl.pathname = `${basePath}${safeSegments.join('/')}`.replace(
      /\/{2,}/g,
      '/',
    );
    baseUrl.search = this.safeQuery(query);

    return baseUrl;
  }

  private safeQuery(query: string): string {
    const normalized = query.replace(/^\?/, '');

    if (normalized.length === 0) {
      return '';
    }

    if (normalized.length > 4096 || this.hasControlCharacters(normalized)) {
      throw new ServiceUnavailableException('Grafana query is unsafe');
    }

    return `?${normalized}`;
  }

  private hasControlCharacters(value: string): boolean {
    return [...value].some((character) => {
      const code = character.charCodeAt(0);

      return code <= 31 || code === 127;
    });
  }

  private extractSessionCookie(response: AxiosResponse<ArrayBuffer>): string {
    const raw = response.headers['set-cookie'];
    const values = Array.isArray(raw) ? raw : raw ? [String(raw)] : [];
    const cookies = values
      .map((value) => value.split(';', 1)[0]?.trim())
      .filter((value): value is string => Boolean(value));

    if (cookies.length === 0) {
      throw new BadGatewayException(
        'Grafana login did not return a session cookie',
      );
    }

    return cookies.join('; ');
  }

  private createRequestBody(body: unknown, contentType?: string): unknown {
    if (body === undefined || body === null) {
      return undefined;
    }

    if (Buffer.isBuffer(body) || typeof body === 'string') {
      return body;
    }

    if (contentType?.includes('application/x-www-form-urlencoded')) {
      return new URLSearchParams(body as Record<string, string>).toString();
    }

    return body;
  }

  private readHeader(
    headers: Record<string, string | string[] | undefined>,
    name: string,
  ): string | undefined {
    const value = headers[name];

    return Array.isArray(value) ? value.join(', ') : value;
  }

  private readResponseHeader(
    headers: unknown,
    name: string,
  ): string | undefined {
    if (!headers || typeof headers !== 'object') {
      return undefined;
    }

    const value = (headers as Record<string, unknown>)[name];

    return typeof value === 'string' || typeof value === 'number'
      ? String(value)
      : undefined;
  }

  private rewriteLocation(location: string, target: URL): string | undefined {
    if (location.startsWith('/grafana')) {
      return location;
    }

    if (location.startsWith('/')) {
      return `/grafana${location}`;
    }

    try {
      const absolute = new URL(location);

      if (absolute.origin === target.origin) {
        return `/grafana${absolute.pathname}${absolute.search}${absolute.hash}`;
      }
    } catch {
      return location;
    }

    return undefined;
  }
}
