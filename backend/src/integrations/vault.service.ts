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

interface VaultKvV2Response<T> {
  data: {
    data: T;
    metadata: {
      created_time: string;
      custom_metadata: Record<string, unknown> | null;
      deletion_time: string;
      destroyed: boolean;
      version: number;
    };
  };
}

interface VaultAppRoleLoginResponse {
  auth: {
    client_token: string;
    lease_duration: number;
    renewable: boolean;
  };
}

interface CachedVaultToken {
  value: string;
  expiresAt: number;
}

interface VaultTransitSignResponse {
  data: {
    signature: string;
    key_version: number;
  };
}

export interface CredentialSecret {
  username: string;
  password: string;
}

@Injectable()
export class VaultService implements OnModuleDestroy {
  private readonly logger = new Logger(VaultService.name);

  private readonly vaultAddress: string;
  private readonly roleId: string;
  private secretId?: string;
  private wrappedSecretId?: string;
  private readonly secretMount: string;
  private readonly secretPath: string;
  private readonly httpsAgent?: Agent;
  private cachedToken?: CachedVaultToken;
  private loginInFlight?: Promise<string>;

  constructor(
    private readonly httpService: HttpService,
    private readonly configService: ConfigService,
  ) {
    this.vaultAddress = this.configService
      .getOrThrow<string>('VAULT_ADDR')
      .replace(/\/+$/, '');

    this.roleId = this.configService.getOrThrow<string>('VAULT_ROLE_ID');
    this.secretId = this.configService.get<string>('VAULT_SECRET_ID');
    this.wrappedSecretId = this.configService.get<string>(
      'VAULT_WRAPPED_SECRET_ID',
    );
    if (!this.secretId && !this.wrappedSecretId) {
      throw new Error(
        'VAULT_WRAPPED_SECRET_ID is required (legacy VAULT_SECRET_ID is accepted only for migration)',
      );
    }

    this.secretMount =
      this.configService.getOrThrow<string>('VAULT_SECRET_MOUNT');

    this.secretPath =
      this.configService.getOrThrow<string>('VAULT_SECRET_PATH');

    if (this.vaultAddress.startsWith('https://')) {
      const caPath = this.configService.getOrThrow<string>('VAULT_CA_PATH');

      if (!existsSync(caPath)) {
        throw new Error(`Vault CA certificate not found: ${caPath}`);
      }

      this.httpsAgent = new Agent({
        ca: readFileSync(caPath),
        rejectUnauthorized: true,
      });
    } else if (this.configService.get<string>('NODE_ENV') === 'production') {
      throw new Error('VAULT_ADDR must use https:// in production');
    }
  }

  onModuleDestroy(): void {
    if (this.cachedToken) {
      this.cachedToken.value = '';
      this.cachedToken = undefined;
    }
    this.loginInFlight = undefined;
    this.secretId = undefined;
    this.wrappedSecretId = undefined;
    this.httpsAgent?.destroy();
  }

  async readSecret<T = CredentialSecret>(
    secretPath = this.secretPath,
    secretMount = this.secretMount,
  ): Promise<T> {
    const mount = this.encodePath(secretMount);
    const path = this.encodePath(secretPath);

    const url = `${this.vaultAddress}/v1/${mount}/data/${path}`;

    try {
      const token = await this.getToken();

      try {
        return await this.readSecretWithToken<T>(url, token);
      } catch (error: unknown) {
        if (this.getHttpStatus(error) !== 403) {
          throw error;
        }

        this.cachedToken = undefined;
        const refreshedToken = await this.getToken();

        return await this.readSecretWithToken<T>(url, refreshedToken);
      }
    } catch (error: unknown) {
      const status = this.getHttpStatus(error);

      if (status !== undefined) {
        this.logger.error(`Vault request failed with HTTP ${status}`);
      } else {
        this.logger.error('Vault request failed');
      }

      throw new ServiceUnavailableException(
        'Не удалось получить секрет из Vault',
      );
    }
  }

  async signAuditCheckpoint(
    checkpoint: Buffer,
    keyName = 'pam-audit-checkpoint',
    transitMount = 'transit',
  ): Promise<{ signature: string; keyVersion: number }> {
    const mount = this.encodePath(transitMount);
    const key = this.encodePath(keyName);
    const url = `${this.vaultAddress}/v1/${mount}/sign/${key}`;

    try {
      const request = async (token: string) => {
        const response = await firstValueFrom(
          this.httpService.post<VaultTransitSignResponse>(
            url,
            {
              input: checkpoint.toString('base64'),
              hash_algorithm: 'sha2-256',
            },
            {
              headers: { 'X-Vault-Token': token },
              httpsAgent: this.httpsAgent,
            },
          ),
        );
        const signature = response.data.data?.signature;
        const keyVersion = response.data.data?.key_version;

        if (
          typeof signature !== 'string' ||
          !signature.startsWith('vault:v') ||
          !Number.isInteger(keyVersion)
        ) {
          throw new Error('Vault Transit returned an invalid signature');
        }

        return { signature, keyVersion };
      };

      const token = await this.getToken();

      try {
        return await request(token);
      } catch (error: unknown) {
        if (this.getHttpStatus(error) !== 403) throw error;
        this.cachedToken = undefined;
        return await request(await this.getToken());
      }
    } catch (error: unknown) {
      const status = this.getHttpStatus(error);
      this.logger.error(
        status === undefined
          ? 'Vault Transit checkpoint signing failed'
          : `Vault Transit checkpoint signing failed with HTTP ${status}`,
      );
      throw new ServiceUnavailableException(
        'Не удалось подписать контрольную точку аудита',
      );
    } finally {
      checkpoint.fill(0);
    }
  }

  private async getToken(): Promise<string> {
    if (this.cachedToken && Date.now() < this.cachedToken.expiresAt) {
      return this.cachedToken.value;
    }

    if (this.loginInFlight) {
      return this.loginInFlight;
    }

    const login = this.loginWithAppRole().finally(() => {
      if (this.loginInFlight === login) {
        this.loginInFlight = undefined;
      }
    });

    this.loginInFlight = login;

    return login;
  }

  private async loginWithAppRole(): Promise<string> {
    const secretId = await this.getSecretId();
    const url = `${this.vaultAddress}/v1/auth/approle/login`;
    const response: AxiosResponse<VaultAppRoleLoginResponse> =
      await firstValueFrom(
        this.httpService.post<VaultAppRoleLoginResponse>(
          url,
          {
            role_id: this.roleId,
            secret_id: secretId,
          },
          {
            httpsAgent: this.httpsAgent,
          },
        ),
      );
    const token = response.data.auth?.client_token;
    const leaseDuration = response.data.auth?.lease_duration;

    if (
      typeof token !== 'string' ||
      token.length === 0 ||
      typeof leaseDuration !== 'number' ||
      leaseDuration <= 0
    ) {
      throw new Error('Vault AppRole login returned an invalid token');
    }

    const leaseMilliseconds = leaseDuration * 1000;
    const refreshSkew = Math.min(30_000, leaseMilliseconds / 2);

    this.cachedToken = {
      value: token,
      expiresAt: Date.now() + leaseMilliseconds - refreshSkew,
    };

    return token;
  }

  private async getSecretId(): Promise<string> {
    if (this.secretId) return this.secretId;
    const wrappingToken = this.wrappedSecretId;
    if (!wrappingToken) {
      throw new Error(
        'Vault AppRole SecretID is unavailable in process memory',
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
      throw new Error('Vault wrapping response does not contain a SecretID');
    }
    this.secretId = secretId;
    return secretId;
  }

  private async readSecretWithToken<T>(url: string, token: string): Promise<T> {
    const response: AxiosResponse<VaultKvV2Response<T>> = await firstValueFrom(
      this.httpService.get<VaultKvV2Response<T>>(url, {
        headers: {
          'X-Vault-Token': token,
        },
        httpsAgent: this.httpsAgent,
      }),
    );
    const secret = response.data.data.data;

    if (
      secret === null ||
      secret === undefined ||
      typeof secret !== 'object' ||
      Array.isArray(secret)
    ) {
      throw new Error('Vault returned a response without secret data');
    }

    return secret;
  }

  private encodePath(path: string): string {
    return path
      .split('/')
      .filter((part) => part.length > 0)
      .map((part) => encodeURIComponent(part))
      .join('/');
  }

  private getHttpStatus(error: unknown): number | undefined {
    if (typeof error === 'object' && error !== null && 'response' in error) {
      const response = (
        error as {
          response?: {
            status?: number;
          };
        }
      ).response;

      return response?.status;
    }

    return undefined;
  }
}
