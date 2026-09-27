import { Buffer } from 'node:buffer';

import {
  BadGatewayException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import { AxiosResponse } from 'axios';

import { Resource } from '../resources/resource.entity';
import {
  ConnectorProfileRegistryService,
  FormCookieConnectorConfig,
} from './connector-profile-registry.service';
import { SensitiveCredential } from './sensitive-credential';
import { DemoCookieSessionState } from './target-session-state';
import { TargetMtlsHttpService } from './target-mtls-http.service';

export interface DemoProxyRequest {
  method: string;
  path: string;
  query: string;
  headers: Record<string, string | string[] | undefined>;
  body: unknown;
}

export interface DemoProxyResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

@Injectable()
export class DemoResourceConnectorService {
  constructor(
    private readonly targetHttpService: TargetMtlsHttpService,
    private readonly profileRegistry: ConnectorProfileRegistryService,
  ) {}

  async createSession(
    resource: Resource,
    credentials: SensitiveCredential,
  ): Promise<DemoCookieSessionState> {
    const config = this.configuration(resource);
    const loginUrl = this.createTargetUrl(resource, config.loginPath, '');
    let response: AxiosResponse<ArrayBuffer>;

    try {
      response = await credentials.withPlaintext(async (username, password) => {
        let serialized = JSON.stringify({
          [config.usernameField]: username,
          [config.passwordField]: password,
        });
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
            timeout: 5000,
            maxContentLength: 64 * 1024,
            maxBodyLength: 64 * 1024,
            validateStatus: () => true,
          });
        } finally {
          requestBody.fill(0);
        }
      });
    } catch {
      throw new ServiceUnavailableException(
        'Could not establish an mTLS connection to the demo resource',
      );
    }

    if (response.status < 200 || response.status >= 300) {
      throw new BadGatewayException(
        `Demo resource rejected target authentication (HTTP ${response.status})`,
      );
    }

    let cookie = this.extractSessionCookie(response, config.sessionCookieNames);

    try {
      const verification = await this.requestWithCookie(
        resource,
        config,
        cookie,
        {
          method: 'GET',
          path: config.verificationPath,
          query: '',
          headers: { accept: 'application/json' },
          body: undefined,
        },
      );

      if (verification.status < 200 || verification.status >= 300) {
        throw new BadGatewayException(
          `Demo resource rejected the created session (HTTP ${verification.status})`,
        );
      }

      return {
        kind: 'demo-cookie',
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
    const rotationUrl = this.createTargetUrl(resource, 'api/password', '');
    const response = await current.withPlaintext(
      async (username, currentPassword) =>
        replacement.withPlaintext(async (replacementUsername, newPassword) => {
          if (replacementUsername !== username) {
            throw new BadGatewayException(
              'Credential rotation cannot change the target username',
            );
          }

          let serialized = JSON.stringify({
            username,
            currentPassword,
            newPassword,
          });
          const requestBody = Buffer.from(serialized, 'utf8');
          serialized = '';

          try {
            return await this.targetHttpService.request<ArrayBuffer>(
              rotationUrl,
              {
                method: 'POST',
                headers: {
                  Accept: 'application/json',
                  'Content-Type': 'application/json',
                  'Content-Length': String(requestBody.length),
                },
                data: requestBody,
                responseType: 'arraybuffer',
                timeout: 5000,
                maxContentLength: 64 * 1024,
                maxBodyLength: 64 * 1024,
                validateStatus: () => true,
              },
            );
          } finally {
            requestBody.fill(0);
          }
        }),
    );

    if (response.status < 200 || response.status >= 300) {
      if (response.status === 404) {
        throw new BadGatewayException(
          'Demo resource does not support credential rotation; restart the updated Ubuntu demo-resource process',
        );
      }

      throw new BadGatewayException(
        `Demo resource rejected credential rotation (HTTP ${response.status})`,
      );
    }

    const verification = await this.createSession(resource, replacement);
    try {
      await this.closeSession(resource, verification);
    } finally {
      verification.cookie.fill(0);
    }
  }

  async verifyCredential(
    resource: Resource,
    credential: SensitiveCredential,
  ): Promise<void> {
    const verification = await this.createSession(resource, credential);

    try {
      await this.closeSession(resource, verification);
    } finally {
      verification.cookie.fill(0);
    }
  }

  async proxy(
    resource: Resource,
    session: DemoCookieSessionState,
    request: DemoProxyRequest,
  ): Promise<DemoProxyResponse> {
    let cookie = session.cookie.toString('utf8');

    try {
      return await this.requestWithCookie(
        resource,
        this.configuration(resource),
        cookie,
        request,
      );
    } finally {
      cookie = '';
    }
  }

  async closeSession(
    resource: Resource,
    session: DemoCookieSessionState,
  ): Promise<void> {
    const config = this.configuration(resource);
    if (!config.logoutPath) return;

    let cookie = session.cookie.toString('utf8');

    try {
      const response = await this.requestWithCookie(resource, config, cookie, {
        method: 'POST',
        path: config.logoutPath,
        query: '',
        headers: { accept: 'application/json' },
        body: undefined,
      });

      if (
        (response.status < 200 || response.status >= 300) &&
        response.status !== 401
      ) {
        throw new BadGatewayException(
          `Demo resource rejected session logout (HTTP ${response.status})`,
        );
      }
    } finally {
      cookie = '';
    }
  }

  private async requestWithCookie(
    resource: Resource,
    config: FormCookieConnectorConfig,
    cookie: string,
    request: DemoProxyRequest,
  ): Promise<DemoProxyResponse> {
    const method = request.method.toUpperCase();

    if (
      !config.allowedMethods.includes(method) ||
      !this.isAllowedPath(request.path, config.allowedPathPrefixes)
    ) {
      throw new BadGatewayException('Demo resource method is not allowed');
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
          },
          data,
          responseType: 'arraybuffer',
          timeout: 5000,
          maxContentLength: 2 * 1024 * 1024,
          maxBodyLength: 64 * 1024,
          validateStatus: () => true,
        },
      );

      if (response.status === 401 || response.status === 403) {
        throw new BadGatewayException(
          `Demo resource rejected the target session (HTTP ${response.status})`,
        );
      }

      const headers: Record<string, string> = {};
      const responseContentType = this.readResponseHeader(
        response.headers,
        'content-type',
      );

      if (responseContentType) {
        headers['Content-Type'] = responseContentType;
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
        'Could not establish an mTLS connection to the demo resource',
      );
    }
  }

  private createTargetUrl(
    resource: Resource,
    requestPath: string,
    query: string,
  ): URL {
    if (resource.connectorType !== 'demo_cookie_proxy' || !resource.targetUrl) {
      throw new ServiceUnavailableException(
        'The resource is not configured with a demo session connector',
      );
    }

    let baseUrl: URL;

    try {
      baseUrl = new URL(resource.targetUrl);
    } catch {
      throw new ServiceUnavailableException('Demo resource URL is invalid');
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
          throw new ServiceUnavailableException(
            'Demo resource path is malformed',
          );
        }

        if (
          decoded === '.' ||
          decoded === '..' ||
          decoded.includes('/') ||
          decoded.includes('\\')
        ) {
          throw new ServiceUnavailableException('Demo resource path is unsafe');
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

    if (normalized.length > 2048 || this.hasControlCharacters(normalized)) {
      throw new ServiceUnavailableException('Demo resource query is unsafe');
    }

    return `?${normalized}`;
  }

  private hasControlCharacters(value: string): boolean {
    return [...value].some((character) => {
      const code = character.charCodeAt(0);

      return code <= 31 || code === 127;
    });
  }

  private extractSessionCookie(
    response: AxiosResponse<ArrayBuffer>,
    allowedNames: string[],
  ): string {
    const raw = response.headers['set-cookie'];
    const values = Array.isArray(raw) ? raw : raw ? [String(raw)] : [];
    const allowed = new Set(allowedNames);
    const cookies = values
      .map((value) => value.split(';', 1)[0]?.trim())
      .filter((value): value is string => {
        const separator = value?.indexOf('=') ?? -1;
        return separator > 0 && allowed.has(value.slice(0, separator));
      });

    if (cookies.length === 0) {
      throw new BadGatewayException(
        'Demo resource login did not return a session cookie',
      );
    }

    return cookies.join('; ');
  }

  private configuration(resource: Resource): FormCookieConnectorConfig {
    if (
      resource.connectorType !== 'demo_cookie_proxy' ||
      resource.connectorProfileCode !== 'generic-json-cookie-v1'
    ) {
      throw new ServiceUnavailableException(
        'The demo resource is not configured with the JSON + Cookie profile',
      );
    }

    return this.profileRegistry.formCookieConfig(
      resource.connectorConfig,
      'demo_cookie_proxy',
    );
  }

  private isAllowedPath(path: string, prefixes: string[]): boolean {
    const normalized = `/${path.replace(/^\/+/, '')}`;
    return prefixes.some(
      (prefix) =>
        prefix === '/' ||
        normalized === prefix ||
        normalized.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`),
    );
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
}
