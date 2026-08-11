import { Buffer } from 'node:buffer';

import {
  BadGatewayException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';

import { Resource } from '../resources/resource.entity';
import { SensitiveCredential } from './sensitive-credential';
import { StaticContentSessionState } from './target-session-state';
import { TargetMtlsHttpService } from './target-mtls-http.service';

@Injectable()
export class WebResourceConnectorService {
  constructor(private readonly targetHttpService: TargetMtlsHttpService) {}

  async createSession(
    resource: Resource,
    credentials: SensitiveCredential,
  ): Promise<StaticContentSessionState> {
    const targetUrl = this.createTargetUrl(resource);

    const response = await credentials.withBasicAuthorization(
      async (authorization) => {
        try {
          return await this.targetHttpService.request<ArrayBuffer>(targetUrl, {
            method: 'GET',
            headers: {
              Authorization: authorization,
              Accept: 'text/html,application/json,text/plain;q=0.9',
            },
            responseType: 'arraybuffer',
            timeout: 5000,
            maxContentLength: 1024 * 1024,
            validateStatus: () => true,
          });
        } catch (error: unknown) {
          if (error instanceof BadGatewayException) {
            throw error;
          }

          throw new ServiceUnavailableException(
            'Could not establish an mTLS connection to the target resource',
          );
        }
      },
    );

    if (response.status < 200 || response.status >= 300) {
      throw new BadGatewayException(
        `Target resource rejected authentication (HTTP ${response.status})`,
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
        'Target resource returned an unsupported content type',
      );
    }

    return {
      kind: 'static-content',
      response: {
        body: Buffer.from(response.data),
        contentType,
      },
    };
  }

  private createTargetUrl(resource: Resource): URL {
    if (resource.connectorType !== 'http_basic' || !resource.targetUrl) {
      throw new ServiceUnavailableException(
        'The resource is not configured with a supported connector',
      );
    }

    let targetUrl: URL;

    try {
      targetUrl = new URL(resource.targetUrl);
    } catch {
      throw new ServiceUnavailableException('Target resource URL is invalid');
    }

    this.targetHttpService.validateTarget(targetUrl);

    return targetUrl;
  }
}
