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

export interface ProxiedResourceResponse {
  body: Buffer;
  contentType: string;
}

@Injectable()
export class WebResourceConnectorService {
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
    await this.fetchResource(resource, credentials);
  }

  async fetchResource(
    resource: Resource,
    credentials: CredentialSecret,
  ): Promise<ProxiedResourceResponse> {
    const targetUrl = this.validateTarget(resource);

    if (!credentials.username || !credentials.password) {
      throw new ServiceUnavailableException(
        'В Vault отсутствуют учётные данные целевого ресурса',
      );
    }

    try {
      const response = await axios.request<ArrayBuffer>({
        url: targetUrl.toString(),
        method: 'GET',
        headers: {
          Authorization: `Basic ${Buffer.from(
            `${credentials.username}:${credentials.password}`,
          ).toString('base64')}`,
          Accept: 'text/html,application/json,text/plain;q=0.9',
        },
        responseType: 'arraybuffer',
        timeout: 5000,
        maxRedirects: 0,
        maxContentLength: 1024 * 1024,
        validateStatus: () => true,
      });

      if (response.status < 200 || response.status >= 300) {
        throw new BadGatewayException(
          `Целевой ресурс отклонил вход (HTTP ${response.status})`,
        );
      }

      const contentType = String(
        response.headers['content-type'] ?? 'text/plain; charset=utf-8',
      ).toLowerCase();

      if (
        !contentType.startsWith('text/html') &&
        !contentType.startsWith('text/plain') &&
        !contentType.startsWith('application/json')
      ) {
        throw new BadGatewayException(
          'Целевой ресурс вернул неподдерживаемый тип содержимого',
        );
      }

      return {
        body: Buffer.from(response.data),
        contentType,
      };
    } catch (error: unknown) {
      if (error instanceof BadGatewayException) {
        throw error;
      }

      throw new ServiceUnavailableException(
        'Не удалось установить соединение с целевым ресурсом',
      );
    }
  }

  private validateTarget(resource: Resource): URL {
    if (resource.connectorType !== 'http_basic' || !resource.targetUrl) {
      throw new ServiceUnavailableException(
        'Для ресурса не настроен поддерживаемый коннектор доступа',
      );
    }

    let targetUrl: URL;

    try {
      targetUrl = new URL(resource.targetUrl);
    } catch {
      throw new ServiceUnavailableException(
        'Для ресурса указан некорректный адрес',
      );
    }

    if (
      !['http:', 'https:'].includes(targetUrl.protocol) ||
      targetUrl.username ||
      targetUrl.password
    ) {
      throw new ServiceUnavailableException(
        'Адрес ресурса не соответствует требованиям безопасности',
      );
    }

    const targetAuthority = `${targetUrl.hostname.toLowerCase()}:${
      targetUrl.port || (targetUrl.protocol === 'https:' ? '443' : '80')
    }`;

    if (!this.allowedTargets.has(targetAuthority)) {
      throw new ServiceUnavailableException(
        'Адрес ресурса отсутствует в разрешённом списке',
      );
    }

    return targetUrl;
  }
}
