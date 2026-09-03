import { existsSync, readFileSync } from 'node:fs';
import { Agent } from 'node:https';

import { HttpService } from '@nestjs/axios';
import {
  Injectable,
  Logger,
  OnModuleDestroy,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { AxiosResponse } from 'axios';
import { firstValueFrom } from 'rxjs';

import { CredentialSecret } from './vault.service';

interface VaultLoginResponse {
  auth: { client_token: string; lease_duration: number; renewable: boolean };
}

interface VaultReadResponse {
  data: {
    data: CredentialSecret;
    metadata: { version: number };
  };
}

interface VaultWriteResponse {
  data: { version: number };
}

interface CachedToken {
  value: string;
  renewable: boolean;
  renewAt: number;
  expiresAt: number;
}

export interface VersionedCredentialSecret {
  secret: CredentialSecret;
  version: number;
}

/** Uses a dedicated AppRole that can only read and update managed credentials. */
@Injectable()
export class VaultRotationService implements OnModuleDestroy {
  private readonly logger = new Logger(VaultRotationService.name);
  private readonly vaultAddress: string;
  private readonly roleId?: string;
  private secretId?: string;
  private wrappedSecretId?: string;
  private readonly httpsAgent?: Agent;
  private cachedToken?: CachedToken;
  private renewalInFlight?: Promise<string>;
  private renewalTimer?: NodeJS.Timeout;

  constructor(
    private readonly httpService: HttpService,
    configService: ConfigService,
  ) {
    this.vaultAddress = configService
      .getOrThrow<string>('VAULT_ADDR')
      .replace(/\/+$/, '');
    this.roleId = configService.get<string>('VAULT_ROTATION_ROLE_ID');
    this.secretId = configService.get<string>('VAULT_ROTATION_SECRET_ID');
    this.wrappedSecretId = configService.get<string>(
      'VAULT_ROTATION_WRAPPED_SECRET_ID',
    );

    if (this.vaultAddress.startsWith('https://')) {
      const caPath = configService.getOrThrow<string>('VAULT_CA_PATH');

      if (!existsSync(caPath)) {
        throw new Error(`Vault CA certificate not found: ${caPath}`);
      }

      this.httpsAgent = new Agent({
        ca: readFileSync(caPath),
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
      });
    }
  }

  isConfigured(): boolean {
    return Boolean(this.roleId && (this.secretId || this.wrappedSecretId));
  }

  onModuleDestroy(): void {
    this.clearCachedToken();
    this.secretId = undefined;
    this.wrappedSecretId = undefined;
    this.renewalInFlight = undefined;
    this.httpsAgent?.destroy();
  }

  async readCredential(
    mount: string,
    path: string,
  ): Promise<VersionedCredentialSecret> {
    const response = await this.requestWithRetry<VaultReadResponse>(
      'get',
      `${this.vaultAddress}/v1/${this.encodePath(mount)}/data/${this.encodePath(path)}`,
    );
    const secret = response.data.data.data;
    const version = response.data.data.metadata?.version;

    if (
      !secret ||
      typeof secret.username !== 'string' ||
      !secret.username ||
      typeof secret.password !== 'string' ||
      !secret.password ||
      !Number.isSafeInteger(version) ||
      version <= 0
    ) {
      throw new ServiceUnavailableException(
        'Vault returned invalid managed credentials',
      );
    }

    return { secret, version };
  }

  async writeCredential(
    mount: string,
    path: string,
    secret: CredentialSecret,
    expectedVersion: number,
  ): Promise<number> {
    const response = await this.requestWithRetry<VaultWriteResponse>(
      'post',
      `${this.vaultAddress}/v1/${this.encodePath(mount)}/data/${this.encodePath(path)}`,
      {
        data: secret,
        options: { cas: expectedVersion },
      },
    );
    const version = response.data.data?.version;

    if (!Number.isSafeInteger(version) || version <= expectedVersion) {
      throw new ServiceUnavailableException(
        'Vault did not confirm the new credential version',
      );
    }

    return version;
  }

  async deleteCredential(mount: string, path: string): Promise<void> {
    await this.requestWithRetry(
      'delete',
      `${this.vaultAddress}/v1/${this.encodePath(mount)}/data/${this.encodePath(path)}`,
      undefined,
      true,
    );
  }

  private async requestWithRetry<T>(
    method: 'get' | 'post' | 'delete',
    url: string,
    body?: unknown,
    allowNotFound = false,
  ): Promise<AxiosResponse<T>> {
    this.requireConfigured();

    try {
      return await this.request<T>(method, url, body, await this.getToken());
    } catch (error: unknown) {
      if (allowNotFound && this.getHttpStatus(error) === 404) {
        return {} as AxiosResponse<T>;
      }

      if (this.getHttpStatus(error) === 403) {
        try {
          const token = await this.refreshRejectedToken();
          return await this.request<T>(method, url, body, token);
        } catch (retryError: unknown) {
          if (allowNotFound && this.getHttpStatus(retryError) === 404) {
            return {} as AxiosResponse<T>;
          }

          throw new ServiceUnavailableException(
            'Credential rotation could not access Vault',
          );
        }
      }

      throw new ServiceUnavailableException(
        'Credential rotation could not access Vault',
      );
    }
  }

  private async request<T>(
    method: 'get' | 'post' | 'delete',
    url: string,
    body: unknown,
    token: string,
  ): Promise<AxiosResponse<T>> {
    const configuration = {
      headers: { 'X-Vault-Token': token },
      httpsAgent: this.httpsAgent,
    };

    if (method === 'get') {
      return firstValueFrom(this.httpService.get<T>(url, configuration));
    }

    if (method === 'delete') {
      return firstValueFrom(this.httpService.delete<T>(url, configuration));
    }

    return firstValueFrom(this.httpService.post<T>(url, body, configuration));
  }

  private async getToken(): Promise<string> {
    if (this.cachedToken) {
      if (Date.now() < this.cachedToken.renewAt) {
        return this.cachedToken.value;
      }

      if (this.cachedToken.renewable) {
        return this.renewToken(this.cachedToken.value);
      }

      if (Date.now() < this.cachedToken.expiresAt) {
        return this.cachedToken.value;
      }

      this.clearCachedToken();
    }

    const secretId = await this.getSecretId();
    const response = await firstValueFrom(
      this.httpService.post<VaultLoginResponse>(
        `${this.vaultAddress}/v1/auth/approle/login`,
        { role_id: this.roleId, secret_id: secretId },
        { httpsAgent: this.httpsAgent },
      ),
    );
    const token = response.data.auth?.client_token;
    const leaseDuration = response.data.auth?.lease_duration;
    const renewable = response.data.auth?.renewable;

    if (
      !token ||
      !Number.isFinite(leaseDuration) ||
      leaseDuration <= 0 ||
      typeof renewable !== 'boolean'
    ) {
      throw new ServiceUnavailableException(
        'Vault rotation AppRole login failed',
      );
    }

    this.cacheToken(token, leaseDuration, renewable);

    return token;
  }

  private async renewToken(token: string): Promise<string> {
    if (this.renewalInFlight) return this.renewalInFlight;
    const renewal = this.performTokenRenewal(token).finally(() => {
      if (this.renewalInFlight === renewal) this.renewalInFlight = undefined;
    });
    this.renewalInFlight = renewal;
    return renewal;
  }

  private async performTokenRenewal(token: string): Promise<string> {
    const response = await firstValueFrom(
      this.httpService.post<VaultLoginResponse>(
        `${this.vaultAddress}/v1/auth/token/renew-self`,
        {},
        {
          headers: { 'X-Vault-Token': token },
          httpsAgent: this.httpsAgent,
        },
      ),
    );
    const renewedToken = response.data.auth?.client_token;
    const leaseDuration = response.data.auth?.lease_duration;
    const renewable = response.data.auth?.renewable;
    if (
      !renewedToken ||
      !Number.isFinite(leaseDuration) ||
      leaseDuration <= 0 ||
      renewable !== true
    ) {
      throw new ServiceUnavailableException(
        'Vault rotation service-token renewal failed',
      );
    }
    this.cacheToken(renewedToken, leaseDuration, true);
    return renewedToken;
  }

  private async refreshRejectedToken(): Promise<string> {
    if (this.cachedToken?.renewable) {
      return this.renewToken(this.cachedToken.value);
    }
    this.clearCachedToken();
    return this.getToken();
  }

  private cacheToken(
    token: string,
    leaseDurationSeconds: number,
    renewable: boolean,
  ): void {
    const now = Date.now();
    const lifetime = leaseDurationSeconds * 1000;
    const renewalLead = Math.min(60_000, lifetime / 3);
    this.cachedToken = {
      value: token,
      renewable,
      renewAt: now + lifetime - renewalLead,
      expiresAt: now + lifetime,
    };
    this.scheduleTokenRenewal(token);
  }

  private clearCachedToken(): void {
    if (this.renewalTimer) {
      clearTimeout(this.renewalTimer);
      this.renewalTimer = undefined;
    }
    if (this.cachedToken) {
      this.cachedToken.value = '';
      this.cachedToken = undefined;
    }
  }

  private scheduleTokenRenewal(token: string): void {
    if (this.renewalTimer) {
      clearTimeout(this.renewalTimer);
      this.renewalTimer = undefined;
    }

    const cached = this.cachedToken;
    if (!cached?.renewable || cached.value !== token) return;

    const delay = Math.max(1_000, cached.renewAt - Date.now());
    this.renewalTimer = setTimeout(() => {
      this.renewalTimer = undefined;
      void this.renewToken(token).catch(() => {
        const current = this.cachedToken;
        if (!current || current.value !== token) return;

        const remaining = current.expiresAt - Date.now();
        if (remaining > 1_000) {
          this.renewalTimer = setTimeout(
            () => this.scheduleTokenRenewal(token),
            Math.min(5_000, Math.max(1_000, remaining - 1_000)),
          );
          this.renewalTimer.unref();
          this.logger.warn(
            'Vault rotation service-token renewal will be retried',
          );
          return;
        }

        this.clearCachedToken();
        this.logger.error(
          'Vault rotation service-token expired after renewal failure; restart the backend to obtain a new single-use AppRole credential',
        );
      });
    }, delay);
    this.renewalTimer.unref();
  }

  private async getSecretId(): Promise<string> {
    if (this.secretId) return this.secretId;
    const wrappingToken = this.wrappedSecretId;
    if (!wrappingToken) {
      throw new ServiceUnavailableException(
        'Vault rotation SecretID is unavailable in process memory',
      );
    }
    const response = await firstValueFrom(
      this.httpService.post<{ data?: { secret_id?: string } }>(
        `${this.vaultAddress}/v1/sys/wrapping/unwrap`,
        {},
        {
          headers: { 'X-Vault-Token': wrappingToken },
          httpsAgent: this.httpsAgent,
        },
      ),
    );
    const secretId = response.data.data?.secret_id;
    this.wrappedSecretId = undefined;
    if (typeof secretId !== 'string' || !secretId) {
      throw new ServiceUnavailableException(
        'Vault rotation wrapping response does not contain a SecretID',
      );
    }
    this.secretId = secretId;
    return secretId;
  }

  private requireConfigured(): void {
    if (!this.isConfigured()) {
      throw new ServiceUnavailableException(
        'Vault credential rotation AppRole is not configured',
      );
    }
  }

  private encodePath(value: string): string {
    return value
      .split('/')
      .filter(Boolean)
      .map((part) => encodeURIComponent(part))
      .join('/');
  }

  private getHttpStatus(error: unknown): number | undefined {
    if (error && typeof error === 'object' && 'response' in error) {
      return (error as { response?: { status?: number } }).response?.status;
    }

    return undefined;
  }
}
