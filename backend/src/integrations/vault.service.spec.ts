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

  it('authenticates again when the cached token approaches expiry', async () => {
    const now = jest.spyOn(Date, 'now');
    now.mockReturnValue(1_000);
    httpService.post
      .mockReturnValueOnce(of(loginResponse('token-1', 60)))
      .mockReturnValueOnce(of(loginResponse('token-2', 60)));
    httpService.get.mockReturnValue(of(secretResponse()));
    const service = createService();

    await service.readSecret<CredentialSecret>();
    now.mockReturnValue(32_000);
    await service.readSecret<CredentialSecret>();

    expect(httpService.post).toHaveBeenCalledTimes(2);
    expect(httpService.get).toHaveBeenLastCalledWith(
      expect.any(String),
      expect.objectContaining({
        headers: {
          'X-Vault-Token': 'token-2',
        },
      }),
    );
  });

  it('re-authenticates once when Vault rejects a cached token', async () => {
    httpService.post
      .mockReturnValueOnce(of(loginResponse('token-1')))
      .mockReturnValueOnce(of(loginResponse('token-2')));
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
    expect(httpService.get).toHaveBeenLastCalledWith(
      expect.any(String),
      expect.objectContaining({
        headers: {
          'X-Vault-Token': 'token-2',
        },
      }),
    );
  });
});
