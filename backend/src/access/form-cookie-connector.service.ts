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
import { FormCookieSessionState } from './target-session-state';
import { TargetMtlsHttpService } from './target-mtls-http.service';

export interface FormCookieProxyRequest {
  method: string;
  path: string;
  query: string;
  headers: Record<string, string | string[] | undefined>;
  body: unknown;
}

export interface FormCookieProxyResponse {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

@Injectable()
export class FormCookieConnectorService {
  constructor(
    private readonly targetHttpService: TargetMtlsHttpService,
    private readonly profileRegistry: ConnectorProfileRegistryService,
  ) {}

  async createSession(
    resource: Resource,
    credentials: SensitiveCredential,
  ): Promise<FormCookieSessionState> {
    const config = this.configuration(resource);
    const loginUrl = this.createTargetUrl(resource, config.loginPath, '');
    let response: AxiosResponse<ArrayBuffer>;

    try {
      response = await credentials.withPlaintext(async (username, password) => {
        let serialized = JSON.stringify({
          [config.usernameField]: username,
          [config.passwordField]: password,
        });
        const body = Buffer.from(serialized, 'utf8');
        serialized = '';

        try {
          return await this.targetHttpService.request<ArrayBuffer>(loginUrl, {
            method: 'POST',
            headers: {
              Accept: 'application/json,text/plain,*/*;q=0.8',
              'Content-Type': 'application/json',
              'Content-Length': String(body.length),
            },
            data: body,
            responseType: 'arraybuffer',
            timeout: 10_000,
            maxContentLength: 1024 * 1024,
            maxBodyLength: 64 * 1024,
            validateStatus: () => true,
          });
        } finally {
          body.fill(0);
        }
      });
    } catch {
      throw new ServiceUnavailableException(
        'Не удалось установить mTLS-соединение с целевым ресурсом',
      );
    }

    if (response.status < 200 || response.status >= 300) {
      throw new BadGatewayException(
        `Целевой ресурс отклонил аутентификацию (HTTP ${response.status})`,
      );
    }

    let cookie = this.extractCookies(response, config.sessionCookieNames);

    try {
      const verification = await this.requestWithCookie(
        resource,
        config,
        cookie,
        {
          method: 'GET',
          path: config.verificationPath,
          query: '',
          headers: { accept: 'application/json,text/html,text/plain' },
          body: undefined,
        },
        true,
      );

      if (verification.status < 200 || verification.status >= 300) {
        verification.body.fill(0);
        throw new BadGatewayException(
          `Целевой ресурс отклонил созданную сессию (HTTP ${verification.status})`,
        );
      }
      verification.body.fill(0);

      return { kind: 'form-cookie', cookie: Buffer.from(cookie, 'utf8') };
    } finally {
      cookie = '';
    }
  }

  async proxy(
    resource: Resource,
    session: FormCookieSessionState,
    request: FormCookieProxyRequest,
    sessionId: string,
  ): Promise<FormCookieProxyResponse> {
    const config = this.configuration(resource);
    let cookie = session.cookie.toString('utf8');

    try {
      const response = await this.requestWithCookie(
        resource,
        config,
        cookie,
        request,
        false,
      );
      const location = response.headers.Location;

      if (location) {
        const rewritten = this.rewriteLocation(resource, location, sessionId);
        if (rewritten) response.headers.Location = rewritten;
        else delete response.headers.Location;
      }

      return response;
    } finally {
      cookie = '';
    }
  }

  async closeSession(
    resource: Resource,
    session: FormCookieSessionState,
  ): Promise<void> {
    const config = this.configuration(resource);

    if (!config.logoutPath) return;

    let cookie = session.cookie.toString('utf8');

    try {
      const response = await this.requestWithCookie(
        resource,
        config,
        cookie,
        {
          method: 'POST',
          path: config.logoutPath,
          query: '',
          headers: { accept: 'application/json,text/plain,*/*;q=0.8' },
          body: undefined,
        },
        true,
      );
      response.body.fill(0);

      if (
        (response.status < 200 || response.status >= 300) &&
        response.status !== 401
      ) {
        throw new BadGatewayException(
          `Целевой ресурс отклонил завершение сессии (HTTP ${response.status})`,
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
    request: FormCookieProxyRequest,
    internal: boolean,
  ): Promise<FormCookieProxyResponse> {
    const method = request.method.toUpperCase();
    const normalizedPath = this.normalizedRequestPath(request.path);

    if (!internal) {
      if (!config.allowedMethods.includes(method)) {
        throw new BadGatewayException('Метод запрещён профилем коннектора');
      }

      if (!this.pathIsAllowed(normalizedPath, config.allowedPathPrefixes)) {
        throw new BadGatewayException('Путь запрещён профилем коннектора');
      }

      const protectedEndpoints = [config.loginPath, config.logoutPath]
        .filter((value): value is string => Boolean(value))
        .map((value) => this.normalizedRequestPath(value));
      if (protectedEndpoints.includes(normalizedPath)) {
        throw new BadGatewayException(
          'Служебная точка аутентификации не доступна через пользовательский прокси',
        );
      }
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
          `Целевой ресурс отклонил серверную сессию (HTTP ${response.status})`,
        );
      }

      const headers: Record<string, string> = {};
      for (const [source, destination] of [
        ['content-type', 'Content-Type'],
        ['content-disposition', 'Content-Disposition'],
        ['location', 'Location'],
      ] as const) {
        const value = this.readResponseHeader(response.headers, source);
        if (value) headers[destination] = value;
      }

      return {
        status: response.status,
        headers,
        body: Buffer.from(response.data),
      };
    } catch (error: unknown) {
      if (error instanceof BadGatewayException) throw error;

      throw new ServiceUnavailableException(
        'Не удалось установить mTLS-соединение с целевым ресурсом',
      );
    }
  }

  private configuration(resource: Resource): FormCookieConnectorConfig {
    if (
      resource.connectorType !== 'form_cookie_proxy' ||
      !resource.targetUrl ||
      resource.connectorProfileCode !== 'generic-json-cookie-v1'
    ) {
      throw new ServiceUnavailableException(
        'Ресурс не настроен для универсального cookie-коннектора',
      );
    }

    return this.profileRegistry.formCookieConfig(resource.connectorConfig);
  }

  private createTargetUrl(
    resource: Resource,
    path: string,
    query: string,
  ): URL {
    let baseUrl: URL;

    try {
      baseUrl = new URL(resource.targetUrl ?? '');
    } catch {
      throw new ServiceUnavailableException('Некорректный URL ресурса');
    }

    this.targetHttpService.validateTarget(baseUrl);
    const safePath = this.normalizedRequestPath(path)
      .split('/')
      .filter(Boolean)
      .map((segment) => encodeURIComponent(decodeURIComponent(segment)))
      .join('/');
    const basePath = baseUrl.pathname.endsWith('/')
      ? baseUrl.pathname
      : `${baseUrl.pathname}/`;
    baseUrl.pathname = `${basePath}${safePath}`.replace(/\/{2,}/g, '/');
    baseUrl.search = this.safeQuery(query);

    return baseUrl;
  }

  private normalizedRequestPath(path: string): string {
    const segments = path
      .replace(/^\/+/, '')
      .split('/')
      .filter(Boolean)
      .map((segment) => {
        let decoded: string;
        try {
          decoded = decodeURIComponent(segment);
        } catch {
          throw new BadGatewayException('Путь ресурса имеет неверный формат');
        }

        if (
          decoded === '.' ||
          decoded === '..' ||
          decoded.includes('/') ||
          decoded.includes('\\')
        ) {
          throw new BadGatewayException('Путь ресурса небезопасен');
        }

        return decoded;
      });

    return `/${segments.join('/')}`;
  }

  private pathIsAllowed(path: string, prefixes: string[]): boolean {
    return prefixes.some((prefix) => {
      const normalized =
        prefix.length > 1 ? prefix.replace(/\/+$/, '') : prefix;
      return (
        normalized === '/' ||
        path === normalized ||
        path.startsWith(`${normalized}/`)
      );
    });
  }

  private extractCookies(
    response: AxiosResponse<ArrayBuffer>,
    allowedNames: string[],
  ): string {
    const raw = response.headers['set-cookie'];
    const values = Array.isArray(raw) ? raw : raw ? [String(raw)] : [];
    const cookies = values
      .map((value) => value.split(';', 1)[0]?.trim())
      .filter((value): value is string => Boolean(value))
      .filter((value) =>
        allowedNames.includes(value.slice(0, value.indexOf('='))),
      );

    if (cookies.length === 0) {
      throw new BadGatewayException(
        'Ответ входа не содержит разрешённую session cookie',
      );
    }

    return cookies.join('; ');
  }

  private rewriteLocation(
    resource: Resource,
    location: string,
    sessionId: string,
  ): string | undefined {
    const base = new URL(resource.targetUrl ?? '');
    let destination: URL;

    try {
      destination = new URL(location, base);
    } catch {
      return undefined;
    }

    if (destination.origin !== base.origin) return undefined;
    const basePath = base.pathname.endsWith('/')
      ? base.pathname
      : `${base.pathname}/`;
    if (!destination.pathname.startsWith(basePath)) return undefined;

    const relativePath = destination.pathname.slice(basePath.length);
    return `/connector/${sessionId}/${relativePath}${destination.search}`;
  }

  private safeQuery(query: string): string {
    const normalized = query.replace(/^\?/, '');
    if (!normalized) return '';

    if (
      normalized.length > 4096 ||
      [...normalized].some((character) => {
        const code = character.charCodeAt(0);
        return code <= 31 || code === 127;
      })
    ) {
      throw new BadGatewayException('Строка запроса небезопасна');
    }

    return `?${normalized}`;
  }

  private createRequestBody(body: unknown, contentType?: string): unknown {
    if (body === undefined || body === null) return undefined;
    if (Buffer.isBuffer(body) || typeof body === 'string') return body;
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
    if (!headers || typeof headers !== 'object') return undefined;
    const value = (headers as Record<string, unknown>)[name];
    return typeof value === 'string' || typeof value === 'number'
      ? String(value)
      : undefined;
  }
}
