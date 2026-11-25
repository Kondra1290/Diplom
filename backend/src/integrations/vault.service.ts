import { existsSync, readFileSync } from 'node:fs';
import { Agent } from 'node:https';

import { HttpService } from '@nestjs/axios';
import {
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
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
  renewable: boolean;
  renewAt: number;
  expiresAt: number;
}

interface VaultTransitSignResponse {
  data: {
    signature: string;
    key_version: number;
  };
}

interface VaultPkiSignResponse {
  data: {
    certificate: string;
    issuing_ca: string;
    ca_chain?: string[];
    serial_number: string;
    expiration: number;
  };
}

export interface IssuedVaultClientCertificate {
  certificate: string;
  issuingCa: string;
  caChain: string[];
  serialNumber: string;
  expiresAt: Date;
}

export interface CredentialSecret {
  username: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  publicKey?: string;
  publicKeyFingerprint?: string;
}

@Injectable()
export class VaultService implements OnModuleInit, OnModuleDestroy {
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
  private renewalInFlight?: Promise<string>;
  private renewalTimer?: NodeJS.Timeout;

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

  async onModuleInit(): Promise<void> {
    // The response-wrapping token delivered by the launcher is deliberately
    // short-lived and single-use. Exchange it during startup instead of
    // waiting for the first user request, which may arrive after its TTL.
    await this.getToken();
    this.logger.log('Vault service token initialized');
  }

  onModuleDestroy(): void {
    this.clearCachedToken();
    this.loginInFlight = undefined;
    this.renewalInFlight = undefined;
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

        const refreshedToken = await this.refreshRejectedToken(token);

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

  async checkHealth(): Promise<void> {
    await firstValueFrom(
      this.httpService.get(`${this.vaultAddress}/v1/sys/health`, {
        httpsAgent: this.httpsAgent,
        timeout: 3_000,
        validateStatus: (status) => [200, 429, 472, 473].includes(status),
      }),
    );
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
        return await request(await this.refreshRejectedToken(token));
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

  async signClientCertificate(
    csrPem: string,
    username: string,
    validityDays: number,
  ): Promise<IssuedVaultClientCertificate> {
    const mount = this.encodePath(
      this.configService.get<string>('VAULT_PKI_MOUNT', 'pki_int'),
    );
    const role = this.encodePath(
      this.configService.get<string>('VAULT_PKI_CLIENT_ROLE', 'pam-client'),
    );
    const url = `${this.vaultAddress}/v1/${mount}/sign/${role}`;
    const request = async (token: string) => {
      const response = await firstValueFrom(
        this.httpService.post<VaultPkiSignResponse>(
          url,
          {
            csr: csrPem,
            common_name: `${username}.pam-token.corp.test`,
            uri_sans: `urn:pam:user:${username}`,
            ttl: `${validityDays * 24}h`,
            format: 'pem',
            exclude_cn_from_sans: true,
          },
          {
            headers: { 'X-Vault-Token': token },
            httpsAgent: this.httpsAgent,
          },
        ),
      );
      const data = response.data.data;
      if (
        typeof data?.certificate !== 'string' ||
        typeof data?.issuing_ca !== 'string' ||
        typeof data?.serial_number !== 'string' ||
        typeof data?.expiration !== 'number'
      ) {
        throw new Error('Vault PKI returned an invalid certificate response');
      }
      return {
        certificate: data.certificate,
        issuingCa: data.issuing_ca,
        caChain: Array.isArray(data.ca_chain) ? data.ca_chain : [],
        serialNumber: data.serial_number,
        expiresAt: new Date(data.expiration * 1000),
      };
    };

    try {
      const token = await this.getToken();
      try {
        return await request(token);
      } catch (error: unknown) {
        if (this.getHttpStatus(error) !== 403) throw error;
        return await request(await this.refreshRejectedToken(token));
      }
    } catch (error: unknown) {
      const status = this.getHttpStatus(error);
      this.logger.error(
        status === undefined
          ? 'Vault PKI client-certificate signing failed'
          : `Vault PKI client-certificate signing failed with HTTP ${status}`,
      );
      throw new ServiceUnavailableException(
        'Vault Intermediate CA не смог выпустить клиентский сертификат',
      );
    }
  }

  async signDeviceCertificate(
    csrPem: string,
    deviceId: string,
    validityDays: number,
  ): Promise<IssuedVaultClientCertificate> {
    const mount = this.encodePath(
      this.configService.get<string>('VAULT_PKI_MOUNT', 'pki_int'),
    );
    const role = this.encodePath(
      this.configService.get<string>('VAULT_PKI_DEVICE_ROLE', 'pam-device'),
    );
    const url = `${this.vaultAddress}/v1/${mount}/sign/${role}`;
    const request = async (token: string) => {
      const response = await firstValueFrom(
        this.httpService.post<VaultPkiSignResponse>(
          url,
          {
            csr: csrPem,
            common_name: `${deviceId}.pam-device.corp.test`,
            uri_sans: `urn:pam:device:${deviceId}`,
            ttl: `${validityDays * 24}h`,
            format: 'pem',
            exclude_cn_from_sans: true,
          },
          {
            headers: { 'X-Vault-Token': token },
            httpsAgent: this.httpsAgent,
          },
        ),
      );
      const data = response.data.data;
      if (
        typeof data?.certificate !== 'string' ||
        typeof data?.issuing_ca !== 'string' ||
        typeof data?.serial_number !== 'string' ||
        typeof data?.expiration !== 'number'
      ) {
        throw new Error('Vault PKI returned an invalid device certificate');
      }
      return {
        certificate: data.certificate,
        issuingCa: data.issuing_ca,
        caChain: Array.isArray(data.ca_chain) ? data.ca_chain : [],
        serialNumber: data.serial_number,
        expiresAt: new Date(data.expiration * 1000),
      };
    };

    try {
      const token = await this.getToken();
      try {
        return await request(token);
      } catch (error: unknown) {
        if (this.getHttpStatus(error) !== 403) throw error;
        return await request(await this.refreshRejectedToken(token));
      }
    } catch (error: unknown) {
      const status = this.getHttpStatus(error);
      this.logger.error(
        status === undefined
          ? 'Vault PKI device-certificate signing failed'
          : `Vault PKI device-certificate signing failed with HTTP ${status}`,
      );
      throw new ServiceUnavailableException(
        'Vault Intermediate CA не смог выпустить сертификат устройства',
      );
    }
  }

  async signLocalAgentServerCertificate(
    csrPem: string,
    validityDays: number,
  ): Promise<IssuedVaultClientCertificate> {
    const mount = this.encodePath(
      this.configService.get<string>('VAULT_PKI_MOUNT', 'pki_int'),
    );
    const role = this.encodePath(
      this.configService.get<string>(
        'VAULT_PKI_LOCAL_AGENT_ROLE',
        'pam-local-agent',
      ),
    );
    const url = `${this.vaultAddress}/v1/${mount}/sign/${role}`;
    const request = async (token: string) => {
      const response = await firstValueFrom(
        this.httpService.post<VaultPkiSignResponse>(
          url,
          {
            csr: csrPem,
            common_name: 'localhost',
            alt_names: 'localhost',
            ip_sans: '127.0.0.1,::1',
            ttl: `${validityDays * 24}h`,
            format: 'pem',
            exclude_cn_from_sans: true,
          },
          {
            headers: { 'X-Vault-Token': token },
            httpsAgent: this.httpsAgent,
          },
        ),
      );
      const data = response.data.data;
      if (
        typeof data?.certificate !== 'string' ||
        typeof data?.issuing_ca !== 'string' ||
        typeof data?.serial_number !== 'string' ||
        typeof data?.expiration !== 'number'
      ) {
        throw new Error(
          'Vault PKI returned an invalid local-agent server certificate',
        );
      }
      return {
        certificate: data.certificate,
        issuingCa: data.issuing_ca,
        caChain: Array.isArray(data.ca_chain) ? data.ca_chain : [],
        serialNumber: data.serial_number,
        expiresAt: new Date(data.expiration * 1000),
      };
    };

    try {
      const token = await this.getToken();
      try {
        return await request(token);
      } catch (error: unknown) {
        if (this.getHttpStatus(error) !== 403) throw error;
        return await request(await this.refreshRejectedToken(token));
      }
    } catch (error: unknown) {
      const status = this.getHttpStatus(error);
      this.logger.error(
        status === undefined
          ? 'Vault PKI local-agent certificate signing failed'
          : `Vault PKI local-agent certificate signing failed with HTTP ${status}`,
      );
      throw new ServiceUnavailableException(
        'Vault Intermediate CA не смог выпустить HTTPS-сертификат локального агента',
      );
    }
  }

  private async getToken(): Promise<string> {
    if (this.cachedToken) {
      if (Date.now() < this.cachedToken.renewAt) {
        return this.cachedToken.value;
      }

      if (this.cachedToken.renewable) {
        const cached = this.cachedToken;
        try {
          return await this.renewToken(cached.value);
        } catch (error: unknown) {
          if (this.cachedToken === cached && Date.now() < cached.expiresAt) {
            this.scheduleTokenRenewal(cached.value);
            this.logger.warn(
              `Vault service-token renewal failed${
                this.getHttpStatus(error) === undefined
                  ? ''
                  : ` (HTTP ${this.getHttpStatus(error)})`
              }; the still-valid token will be used while renewal is retried`,
            );
            return cached.value;
          }

          this.clearCachedToken();
          throw error;
        }
      }

      if (Date.now() < this.cachedToken.expiresAt) {
        return this.cachedToken.value;
      }

      this.clearCachedToken();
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
    const renewable = response.data.auth?.renewable;

    if (
      typeof token !== 'string' ||
      token.length === 0 ||
      typeof leaseDuration !== 'number' ||
      leaseDuration <= 0 ||
      typeof renewable !== 'boolean'
    ) {
      throw new Error('Vault AppRole login returned an invalid token');
    }

    this.cacheToken(token, leaseDuration, renewable);

    return token;
  }

  private async renewToken(token: string): Promise<string> {
    if (this.renewalInFlight) {
      return this.renewalInFlight;
    }

    const renewal = this.performTokenRenewal(token).finally(() => {
      if (this.renewalInFlight === renewal) {
        this.renewalInFlight = undefined;
      }
    });
    this.renewalInFlight = renewal;
    return renewal;
  }

  private async performTokenRenewal(token: string): Promise<string> {
    const response = await firstValueFrom(
      this.httpService.post<VaultAppRoleLoginResponse>(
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
      typeof renewedToken !== 'string' ||
      !renewedToken ||
      typeof leaseDuration !== 'number' ||
      leaseDuration <= 0 ||
      renewable !== true
    ) {
      throw new Error('Vault returned an invalid service-token renewal');
    }

    this.cacheToken(renewedToken, leaseDuration, true);
    return renewedToken;
  }

  private async refreshRejectedToken(rejectedToken: string): Promise<string> {
    if (
      this.cachedToken?.value === rejectedToken &&
      this.cachedToken.renewable
    ) {
      return this.renewToken(rejectedToken);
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
    const leaseMilliseconds = leaseDurationSeconds * 1000;
    const renewalLead = Math.min(60_000, leaseMilliseconds / 3);
    this.cachedToken = {
      value: token,
      renewable,
      renewAt: now + leaseMilliseconds - renewalLead,
      expiresAt: now + leaseMilliseconds,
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
      void this.renewToken(token).catch((error: unknown) => {
        const current = this.cachedToken;
        if (!current || current.value !== token) return;

        const remaining = current.expiresAt - Date.now();
        if (remaining > 1_000) {
          this.renewalTimer = setTimeout(
            () => this.scheduleTokenRenewal(token),
            Math.min(5_000, Math.max(1_000, remaining - 1_000)),
          );
          this.renewalTimer.unref();
          this.logger.warn('Vault service-token renewal will be retried');
          return;
        }

        this.clearCachedToken();
        this.logger.error(
          `Vault service-token expired after renewal failure${
            this.getHttpStatus(error) === undefined
              ? ''
              : ` (HTTP ${this.getHttpStatus(error)})`
          }; restart the backend to obtain a new single-use AppRole credential`,
        );
      });
    }, delay);
    this.renewalTimer.unref();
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
