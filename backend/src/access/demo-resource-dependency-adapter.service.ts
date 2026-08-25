import { BadGatewayException, Injectable } from '@nestjs/common';

import {
  CredentialDependencyAdapter,
  CredentialDependencyDescriptor,
} from './credential-dependency-adapter';
import { SensitiveCredential } from './sensitive-credential';
import { TargetMtlsHttpService } from './target-mtls-http.service';

export const DEMO_RESOURCE_DEPENDENCY_TYPE = 'demo_resource_password_consumer';

@Injectable()
export class DemoResourceDependencyAdapterService implements CredentialDependencyAdapter {
  constructor(private readonly targetHttpService: TargetMtlsHttpService) {}

  supports(dependencyType: string): boolean {
    return dependencyType === DEMO_RESOURCE_DEPENDENCY_TYPE;
  }

  validateTarget(target: string): void {
    const url = this.parseTarget(target);
    this.targetHttpService.validateTarget(url);

    if (!/^\/dependencies\/[A-Za-z0-9_-]+\/$/.test(url.pathname)) {
      throw new BadGatewayException(
        'Demo dependency target must use /dependencies/<name>/',
      );
    }
  }

  async rotateCredential(
    dependency: CredentialDependencyDescriptor,
    current: SensitiveCredential,
    replacement: SensitiveCredential,
  ): Promise<void> {
    const target = this.endpoint(dependency, 'api/password');
    const response = await current.withPlaintext(
      async (username, currentPassword) =>
        replacement.withPlaintext(async (replacementUsername, newPassword) => {
          if (replacementUsername !== username) {
            throw new BadGatewayException(
              'Dependency rotation cannot change the username',
            );
          }

          return this.post(target, {
            username,
            currentPassword,
            newPassword,
          });
        }),
    );

    if (response.status < 200 || response.status >= 300) {
      throw new BadGatewayException(
        `Demo dependency rejected credential rotation (HTTP ${response.status})`,
      );
    }
  }

  async verifyCredential(
    dependency: CredentialDependencyDescriptor,
    credential: SensitiveCredential,
  ): Promise<void> {
    const target = this.endpoint(dependency, 'api/verify');
    const response = await credential.withPlaintext((username, password) =>
      this.post(target, { username, password }),
    );

    if (response.status < 200 || response.status >= 300) {
      throw new BadGatewayException(
        `Demo dependency rejected credential verification (HTTP ${response.status})`,
      );
    }
  }

  private endpoint(
    dependency: CredentialDependencyDescriptor,
    relativePath: string,
  ): URL {
    if (!this.supports(dependency.dependencyType)) {
      throw new BadGatewayException('Unsupported credential dependency type');
    }

    const target = this.parseTarget(dependency.target);
    this.validateTarget(target.toString());
    return new URL(relativePath, target);
  }

  private parseTarget(target: string): URL {
    try {
      return new URL(target);
    } catch {
      throw new BadGatewayException('Credential dependency target is invalid');
    }
  }

  private async post(
    target: URL,
    payload: Record<string, string>,
  ): Promise<{ status: number }> {
    let serialized = JSON.stringify(payload);
    const requestBody = Buffer.from(serialized, 'utf8');
    serialized = '';

    try {
      return await this.targetHttpService.request<ArrayBuffer>(target, {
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
      for (const key of Object.keys(payload)) {
        payload[key] = '';
      }
    }
  }
}
