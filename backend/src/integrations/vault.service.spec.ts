import { HttpService } from '@nestjs/axios';
import { ConfigService } from '@nestjs/config';
import { AxiosResponse } from 'axios';
import { of, throwError } from 'rxjs';

import { CredentialSecret, VaultService } from './vault.service';

describe('VaultService', () => {
  const httpService = {
    post: jest.fn(),
    get: jest.fn(),
  };
  const configuration: Record<string, string> = {
    VAULT_ADDR: 'https://localhost:8300',
    VAULT_ROLE_ID: 'role-id',
    VAULT_SECRET_ID: 'secret-id',
    VAULT_SECRET_MOUNT: 'secret',
    VAULT_SECRET_PATH: 'test-app',
    VAULT_CA_PATH: 'certs/ca-cert.pem',
    VAULT_PKI_MOUNT: 'pki_int',
    VAULT_PKI_CLIENT_ROLE: 'pam-client',
    VAULT_PKI_LOCAL_AGENT_ROLE: 'pam-local-agent',
    NODE_ENV: 'test',
  };
  const configService = {
    getOrThrow: jest.fn((key: string) => {
      const value = configuration[key];

      if (value === undefined) {
        throw new Error(`Missing configuration: ${key}`);
      }

      return value;
    }),
    get: jest.fn((key: string) => configuration[key]),
  };

  beforeEach(() => {
    jest.restoreAllMocks();
    httpService.post.mockReset();
    httpService.get.mockReset();
    configService.getOrThrow.mockClear();
    configService.get.mockClear();
  });

  function createService(): VaultService {
    return new VaultService(
      httpService as unknown as HttpService,
      configService as unknown as ConfigService,
    );
  }

  function loginResponse(token: string, leaseDuration = 900): AxiosResponse {
    return {
      data: {
        auth: {
          client_token: token,
          lease_duration: leaseDuration,
          renewable: true,
        },
      },
    } as AxiosResponse;
  }

  function secretResponse(): AxiosResponse {
    return {
      data: {
        data: {
          data: {
            username: 'service-user',
            password: 'secret-value',
          },
          metadata: {},
        },
      },
    } as AxiosResponse;
  }

  it('issues a localhost-only ServerAuth certificate for the local agent', async () => {
    httpService.post
      .mockReturnValueOnce(of(loginResponse('token-1')))
      .mockReturnValueOnce(
        of({
          data: {
            data: {
              certificate: 'server-certificate',
              issuing_ca: 'intermediate-ca',
              ca_chain: ['root-ca'],
              serial_number: '01:02',
              expiration: 1_800_000_000,
            },
          },
        }),
      );
    const service = createService();

    await expect(
      service.signLocalAgentServerCertificate('csr-pem', 365),
    ).resolves.toEqual(
      expect.objectContaining({
        certificate: 'server-certificate',
        issuingCa: 'intermediate-ca',
        caChain: ['root-ca'],
      }),
    );
    expect(httpService.post).toHaveBeenNthCalledWith(
      2,
      'https://localhost:8300/v1/pki_int/sign/pam-local-agent',
      expect.objectContaining({
        csr: 'csr-pem',
        common_name: 'localhost',
        alt_names: 'localhost',
        ip_sans: '127.0.0.1,::1',
        exclude_cn_from_sans: true,
      }),
      expect.objectContaining({ headers: { 'X-Vault-Token': 'token-1' } }),
    );
  });

  it('caches the short-lived AppRole token in memory', async () => {
    httpService.post.mockReturnValue(of(loginResponse('token-1')));
    httpService.get.mockReturnValue(of(secretResponse()));
    const service = createService();

    await service.readSecret<CredentialSecret>();
    await service.readSecret<CredentialSecret>();

    expect(httpService.post).toHaveBeenCalledTimes(1);
    expect(httpService.get).toHaveBeenCalledTimes(2);
    expect(httpService.get).toHaveBeenLastCalledWith(
      'https://localhost:8300/v1/secret/data/test-app',
      expect.objectContaining({
        headers: {
          'X-Vault-Token': 'token-1',
        },
      }),
    );
  });

  it('unwraps a single-use SecretID and never requires it in configuration', async () => {
    delete configuration.VAULT_SECRET_ID;
    configuration.VAULT_WRAPPED_SECRET_ID = 'wrapping-token';
    httpService.post
      .mockReturnValueOnce(
        of({ data: { data: { secret_id: 'ephemeral-secret-id' } } }),
      )
      .mockReturnValueOnce(of(loginResponse('token-from-wrapped-secret')));
    httpService.get.mockReturnValue(of(secretResponse()));

    try {
      const service = createService();
      await service.readSecret<CredentialSecret>();
      await service.readSecret<CredentialSecret>();

      expect(httpService.post).toHaveBeenNthCalledWith(
        1,
        'https://localhost:8300/v1/sys/wrapping/unwrap',
        {},
        expect.objectContaining({
          headers: { 'X-Vault-Token': 'wrapping-token' },
        }),
      );
      expect(httpService.post).toHaveBeenNthCalledWith(
        2,
        'https://localhost:8300/v1/auth/approle/login',
        {
          role_id: 'role-id',
          secret_id: 'ephemeral-secret-id',
        },
        expect.any(Object),
      );
      expect(httpService.post).toHaveBeenCalledTimes(2);
    } finally {
      configuration.VAULT_SECRET_ID = 'secret-id';
      delete configuration.VAULT_WRAPPED_SECRET_ID;
    }
  });

  it('exchanges the short-lived wrapping token during module initialization', async () => {
    delete configuration.VAULT_SECRET_ID;
    configuration.VAULT_WRAPPED_SECRET_ID = 'startup-wrapping-token';
    httpService.post
      .mockReturnValueOnce(
        of({ data: { data: { secret_id: 'startup-secret-id' } } }),
      )
      .mockReturnValueOnce(of(loginResponse('startup-service-token')));

    try {
      const service = createService();
      await service.onModuleInit();

      expect(httpService.post).toHaveBeenNthCalledWith(
        1,
        'https://localhost:8300/v1/sys/wrapping/unwrap',
        {},
        expect.objectContaining({
          headers: { 'X-Vault-Token': 'startup-wrapping-token' },
        }),
      );
      expect(httpService.post).toHaveBeenNthCalledWith(
        2,
        'https://localhost:8300/v1/auth/approle/login',
        {
          role_id: 'role-id',
          secret_id: 'startup-secret-id',
        },
        expect.any(Object),
      );
      expect(httpService.post).toHaveBeenCalledTimes(2);
    } finally {
      configuration.VAULT_SECRET_ID = 'secret-id';
      delete configuration.VAULT_WRAPPED_SECRET_ID;
    }
  });

  it('renews the service token when it approaches expiry', async () => {
    const now = jest.spyOn(Date, 'now');
    now.mockReturnValue(1_000);
    httpService.post
      .mockReturnValueOnce(of(loginResponse('token-1', 60)))
      .mockReturnValueOnce(of(loginResponse('token-1', 60)));
    httpService.get.mockReturnValue(of(secretResponse()));
    const service = createService();

    await service.readSecret<CredentialSecret>();
    now.mockReturnValue(42_000);
    await service.readSecret<CredentialSecret>();

    expect(httpService.post).toHaveBeenCalledTimes(2);
    expect(httpService.post).toHaveBeenNthCalledWith(
      2,
      'https://localhost:8300/v1/auth/token/renew-self',
      {},
      expect.objectContaining({
        headers: { 'X-Vault-Token': 'token-1' },
      }),
    );
    expect(httpService.get).toHaveBeenLastCalledWith(
      expect.any(String),
      expect.objectContaining({
        headers: {
          'X-Vault-Token': 'token-1',
        },
      }),
    );
  });

  it('uses a still-valid token while a failed renewal is retried', async () => {
    jest.useFakeTimers({ now: 1_000 });
    httpService.post
      .mockReturnValueOnce(of(loginResponse('token-1', 60)))
      .mockReturnValueOnce(throwError(() => ({ response: { status: 400 } })));
    httpService.get.mockReturnValue(of(secretResponse()));
    const service = createService();

    try {
      await service.readSecret<CredentialSecret>();
      jest.setSystemTime(42_000);

      await expect(service.readSecret<CredentialSecret>()).resolves.toEqual({
        username: 'service-user',
        password: 'secret-value',
      });
      expect(httpService.get).toHaveBeenLastCalledWith(
        expect.any(String),
        expect.objectContaining({
          headers: { 'X-Vault-Token': 'token-1' },
        }),
      );
    } finally {
      service.onModuleDestroy();
      jest.useRealTimers();
    }
  });

  it('renews an idle service token before it expires', async () => {
    jest.useFakeTimers({ now: 1_000 });
    httpService.post
      .mockReturnValueOnce(of(loginResponse('token-1', 60)))
      .mockReturnValueOnce(of(loginResponse('token-1', 60)));
    httpService.get.mockReturnValue(of(secretResponse()));
    const service = createService();

    try {
      await service.readSecret<CredentialSecret>();
      await jest.advanceTimersByTimeAsync(40_000);

      expect(httpService.post).toHaveBeenCalledTimes(2);
      expect(httpService.post).toHaveBeenNthCalledWith(
        2,
        'https://localhost:8300/v1/auth/token/renew-self',
        {},
        expect.objectContaining({
          headers: { 'X-Vault-Token': 'token-1' },
        }),
      );
    } finally {
      service.onModuleDestroy();
      jest.useRealTimers();
    }
  });

  it('renews once when Vault rejects a cached service token', async () => {
    httpService.post
      .mockReturnValueOnce(of(loginResponse('token-1')))
      .mockReturnValueOnce(of(loginResponse('token-1')));
    httpService.get
      .mockReturnValueOnce(
        throwError(() => ({
          response: {
            status: 403,
          },
        })),
      )
      .mockReturnValueOnce(of(secretResponse()));
    const service = createService();

    await expect(service.readSecret<CredentialSecret>()).resolves.toEqual({
      username: 'service-user',
      password: 'secret-value',
    });
    expect(httpService.post).toHaveBeenCalledTimes(2);
    expect(httpService.post).toHaveBeenNthCalledWith(
      2,
      'https://localhost:8300/v1/auth/token/renew-self',
      {},
      expect.objectContaining({
        headers: { 'X-Vault-Token': 'token-1' },
      }),
    );
    expect(httpService.get).toHaveBeenLastCalledWith(
      expect.any(String),
      expect.objectContaining({
        headers: {
          'X-Vault-Token': 'token-1',
        },
      }),
    );
  });

  it('issues hardware certificates in the constrained per-user namespace', async () => {
    httpService.post
      .mockReturnValueOnce(of(loginResponse('token-1')))
      .mockReturnValueOnce(
        of({
          data: {
            data: {
              certificate: 'certificate-pem',
              issuing_ca: 'issuing-ca-pem',
              ca_chain: ['root-ca-pem'],
              serial_number: '01:02',
              expiration: 1_800_000_000,
            },
          },
        }),
      );
    const service = createService();

    await service.signClientCertificate('csr-pem', 'ivanov', 365);

    expect(httpService.post).toHaveBeenNthCalledWith(
      2,
      'https://localhost:8300/v1/pki_int/sign/pam-client',
      expect.objectContaining({
        csr: 'csr-pem',
        common_name: 'ivanov.pam-token.corp.test',
        uri_sans: 'urn:pam:user:ivanov',
      }),
      expect.objectContaining({
        headers: { 'X-Vault-Token': 'token-1' },
      }),
    );
  });
});
