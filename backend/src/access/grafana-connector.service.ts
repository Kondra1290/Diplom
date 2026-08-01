import { Buffer } from 'node:buffer';

import {
  BadGatewayException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import axios from 'axios';

import { CredentialSecret } from '../integrations/vault.service';
import { Resource } from '../resources/resource.entity';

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
  private readonly allowedTargets: Set<string>;

  constructor(private readonly configService: ConfigService) {
    this.allowedTargets = new Set(
      (this.configService.get<string>('ACCESS_TARGET_ALLOWLIST') ?? '')
        .split(',')
        .map((target) => target.trim().toLowerCase())
        .filter(Boolean),
    );

    if (this.allowedTargets.size === 0) {
      throw new Error(
        'ACCESS_TARGET_ALLOWLIST must contain at least one host:port',
      );
    }
  }

  async verifyAccess(
    resource: Resource,
    credentials: CredentialSecret,
  ): Promise<void> {
    const response = await this.request(resource, credentials, {
      method: 'GET',
      path: 'api/user',
      query: '',
      headers: { accept: 'application/json' },
      body: undefined,
    });

    if (response.status < 200 || response.status >= 300) {
      throw new BadGatewayException(
        `Grafana rejected target authentication (HTTP ${response.status})`,
      );
    }
  }

  async proxy(
    resource: Resource,
    credentials: CredentialSecret,
    request: GrafanaProxyRequest,
  ): Promise<GrafanaProxyResponse> {
    return this.request(resource, credentials, request);
  }

  private async request(
    resource: Resource,
    credentials: CredentialSecret,
    request: GrafanaProxyRequest,
  ): Promise<GrafanaProxyResponse> {
    const targetUrl = this.createTargetUrl(
      resource,
      request.path,
      request.query,
    );

    if (!credentials.username || !credentials.password) {
      throw new ServiceUnavailableException(
        'Grafana credentials are missing from Vault',
      );
    }

    const contentType = this.readHeader(request.headers, 'content-type');
    const data = this.createRequestBody(request.body, contentType);

    try {
      const response = await axios.request<ArrayBuffer>({
        url: targetUrl.toString(),
        method: request.method.toUpperCase(),
        headers: {
          Authorization: `Basic ${Buffer.from(
            `${credentials.username}:${credentials.password}`,
          ).toString('base64')}`,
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
        maxRedirects: 0,
        maxContentLength: 10 * 1024 * 1024,
        maxBodyLength: 1024 * 1024,
        validateStatus: () => true,
      });

      if (response.status === 401 || response.status === 403) {
        throw new BadGatewayException(
          `Grafana rejected target authentication (HTTP ${response.status})`,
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
      const location = this.readResponseHeader(response.headers, 'location');

      if (responseContentType) {
        headers['Content-Type'] = String(responseContentType);
      }

      if (contentDisposition) {
        headers['Content-Disposition'] = String(contentDisposition);
      }

      if (location) {
        headers.Location = this.rewriteLocation(
          String(location),
          new URL(resource.targetUrl ?? ''),
        );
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
        'Could not establish a connection to Grafana',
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

    if (
      !['http:', 'https:'].includes(baseUrl.protocol) ||
      baseUrl.username ||
      baseUrl.password
    ) {
      throw new ServiceUnavailableException(
        'Grafana target URL does not meet security requirements',
      );
    }

    const authority = `${baseUrl.hostname.toLowerCase()}:${
      baseUrl.port || (baseUrl.protocol === 'https:' ? '443' : '80')
    }`;

    if (!this.allowedTargets.has(authority)) {
      throw new ServiceUnavailableException(
        'Grafana target is absent from ACCESS_TARGET_ALLOWLIST',
      );
    }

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
    baseUrl.search = query ? `?${query.replace(/^\?/, '')}` : '';

    return baseUrl;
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

  private rewriteLocation(location: string, target: URL): string {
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

    return location;
  }
}
