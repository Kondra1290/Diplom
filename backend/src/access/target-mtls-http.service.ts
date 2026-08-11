import { existsSync, readFileSync } from 'node:fs';
import { Agent } from 'node:https';
import { isAbsolute, resolve } from 'node:path';

import {
  Injectable,
  OnModuleDestroy,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import axios, { AxiosRequestConfig, AxiosResponse } from 'axios';

@Injectable()
export class TargetMtlsHttpService implements OnModuleDestroy {
  private readonly allowedTargets: Set<string>;
  private readonly httpsAgent: Agent;

  constructor(private readonly configService: ConfigService) {
    this.allowedTargets = new Set(
      this.configService
        .getOrThrow<string>('ACCESS_TARGET_ALLOWLIST')
        .split(',')
        .map((target) => target.trim().toLowerCase())
        .filter(Boolean),
    );

    if (this.allowedTargets.size === 0) {
      throw new Error(
        'ACCESS_TARGET_ALLOWLIST must contain at least one host:port',
      );
    }

    const caPath = this.resolveConfiguredPath('ACCESS_TARGET_CA_PATH');
    const certificatePath = this.resolveConfiguredPath(
      'ACCESS_TARGET_CLIENT_CERT_PATH',
    );
    const keyPath = this.resolveConfiguredPath('ACCESS_TARGET_CLIENT_KEY_PATH');

    this.httpsAgent = new Agent({
      ca: readFileSync(caPath),
      cert: readFileSync(certificatePath),
      key: readFileSync(keyPath),
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      keepAlive: true,
      maxSockets: 50,
    });
  }

  async request<T = ArrayBuffer>(
    target: URL,
    configuration: Omit<
      AxiosRequestConfig,
      'url' | 'httpsAgent' | 'httpAgent' | 'proxy' | 'maxRedirects'
    >,
  ): Promise<AxiosResponse<T>> {
    this.validateTarget(target);

    return axios.request<T>({
      ...configuration,
      url: target.toString(),
      httpsAgent: this.httpsAgent,
      proxy: false,
      maxRedirects: 0,
    });
  }

  validateTarget(target: URL): void {
    if (target.protocol !== 'https:' || target.username || target.password) {
      throw new ServiceUnavailableException(
        'Target resource must use HTTPS with no credentials in its URL',
      );
    }

    const authority = `${target.hostname.toLowerCase()}:${target.port || '443'}`;

    if (!this.allowedTargets.has(authority)) {
      throw new ServiceUnavailableException(
        'Target resource is absent from ACCESS_TARGET_ALLOWLIST',
      );
    }
  }

  onModuleDestroy(): void {
    this.httpsAgent.destroy();
  }

  private resolveConfiguredPath(name: string): string {
    const configuredPath = this.configService.getOrThrow<string>(name);
    const resolvedPath = isAbsolute(configuredPath)
      ? configuredPath
      : resolve(process.cwd(), configuredPath);

    if (!existsSync(resolvedPath)) {
      throw new Error(`${name} file was not found: ${resolvedPath}`);
    }

    return resolvedPath;
  }
}
