import { existsSync, readFileSync } from 'node:fs';
import { Agent } from 'node:https';

import { HttpService } from '@nestjs/axios';
import {
  Injectable,
  OnModuleDestroy,
  OnModuleInit,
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
  expiresAt: number;
  renewable: boolean;
}

export interface VersionedCredentialSecret {
  secret: CredentialSecret;
  version: number;
}

/** Uses a dedicated AppRole that can only read and update managed credentials. */
@Injectable()
export class VaultRotationService implements OnModuleInit, OnModuleDestroy {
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
    this.roleId =
      process.env.VAULT_ROTATION_ROLE_ID ??
      configService.get<string>('VAULT_ROTATION_ROLE_ID');
    this.secretId = configService.get<string>('VAULT_ROTATION_SECRET_ID');
    this.wrappedSecretId =
      process.env.VAULT_ROTATION_WRAPPED_SECRET_ID ??
      configService.get<string>('VAULT_ROTATION_WRAPPED_SECRET_ID');
    // Do not leave the one-time wrapping token in the process environment
    // after the rotation service has captured it.
    delete process.env.VAULT_ROTATION_WRAPPED_SECRET_ID;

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
    return Boolean(
      this.roleId &&
        (this.cachedToken?.value || this.secretId || this.wrappedSecretId),
    );
  }

  async onModuleInit(): Promise<void> {
    if (this.isConfigured()) {
      // Rotation can remain idle for hours, while its wrapping token is valid
      // for only minutes. Exchange it for the renewable periodic token now.
      await this.getToken();
    }
  }

  onModuleDestroy(): void {
    if (this.renewalTimer) {
      clearTimeout(this.renewalTimer);
      this.renewalTimer = undefined;
    }
    if (this.cachedToken) {
      this.cachedToken.value = '';
      this.cachedToken = undefined;
    }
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
          return await this.request<T>(
            method,
            url,
            body,
            await this.renewToken(),
          );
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
      const remaining = this.cachedToken.expiresAt - Date.now();
      if (remaining > 30_000) {
        return this.cachedToken.value;
      }
      if (this.cachedToken.renewable && remaining > 0) {
        return this.renewToken();
      }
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
      renewable !== true
    ) {
      throw new ServiceUnavailableException(
        'Vault rotation AppRole login failed',
      );
    }

    this.storeRenewableToken(token, leaseDuration);
    this.secretId = undefined;

    return token;
  }

  private async renewToken(): Promise<string> {
    if (this.renewalInFlight) return this.renewalInFlight;
    const cached = this.cachedToken;
    if (!cached || !cached.renewable || Date.now() >= cached.expiresAt) {
      throw new ServiceUnavailableException(
        'Vault rotation token expired before renewal',
      );
    }
    const renewal = firstValueFrom(
      this.httpService.post<VaultLoginResponse>(
        `${this.vaultAddress}/v1/auth/token/renew-self`,
        {},
        {
          headers: { 'X-Vault-Token': cached.value },
          httpsAgent: this.httpsAgent,
        },
      ),
    )
      .then((response) => {
        const token = response.data.auth?.client_token || cached.value;
        const leaseDuration = response.data.auth?.lease_duration;
        if (
          !Number.isFinite(leaseDuration) ||
          leaseDuration <= 0 ||
          response.data.auth?.renewable !== true
        ) {
          throw new Error('Vault returned an invalid rotation-token renewal');
        }
        this.storeRenewableToken(token, leaseDuration);
        return token;
      })
      .finally(() => {
        if (this.renewalInFlight === renewal) this.renewalInFlight = undefined;
      });
    this.renewalInFlight = renewal;
    return renewal;
  }

  private storeRenewableToken(token: string, leaseDuration: number): void {
    const lifetime = leaseDuration * 1000;
    this.cachedToken = {
      value: token,
      expiresAt: Date.now() + lifetime,
      renewable: true,
    };
    this.scheduleRenewal(Math.max(1_000, Math.floor(lifetime / 2)));
  }

  private scheduleRenewal(delayMilliseconds: number): void {
    if (this.renewalTimer) clearTimeout(this.renewalTimer);
    this.renewalTimer = setTimeout(() => {
      void this.renewToken().catch(() => {
        const remaining = (this.cachedToken?.expiresAt ?? 0) - Date.now();
        if (remaining > 1_000) {
          this.scheduleRenewal(
            Math.max(1_000, Math.min(10_000, Math.floor(remaining / 2))),
          );
        }
      });
    }, delayMilliseconds);
    this.renewalTimer.unref?.();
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
