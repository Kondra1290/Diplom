import { HttpService } from '@nestjs/axios';
import { ConfigService } from '@nestjs/config';
import { AxiosResponse } from 'axios';
import { of } from 'rxjs';

import { VaultRotationService } from './vault-rotation.service';

describe('VaultRotationService', () => {
  const httpService = {
    post: jest.fn(),
    get: jest.fn(),
    delete: jest.fn(),
  };
  const configuration: Record<string, string> = {
    VAULT_ADDR: 'https://localhost:8300',
    VAULT_CA_PATH: 'certs/ca-cert.pem',
    VAULT_ROTATION_ROLE_ID: 'rotation-role-id',
    VAULT_ROTATION_WRAPPED_SECRET_ID: 'rotation-wrapping-token',
  };
  const configService = {
    getOrThrow: jest.fn((key: string) => {
      const value = configuration[key];
      if (value === undefined) throw new Error(`Missing configuration: ${key}`);
      return value;
    }),
    get: jest.fn((key: string) => configuration[key]),
  };

  beforeEach(() => {
    httpService.post.mockReset();
    httpService.get.mockReset();
    httpService.delete.mockReset();
  });

  it('consumes its wrapped SecretID during module initialization', async () => {
    httpService.post
      .mockReturnValueOnce(
        of({ data: { data: { secret_id: 'rotation-secret-id' } } }),
      )
      .mockReturnValueOnce(
        of({
          data: {
            auth: {
              client_token: 'rotation-periodic-token',
              lease_duration: 300,
              renewable: true,
            },
          },
        } as AxiosResponse),
      );
    const service = new VaultRotationService(
      httpService as unknown as HttpService,
      configService as unknown as ConfigService,
    );

    await service.onModuleInit();

    expect(service.isConfigured()).toBe(true);

    expect(httpService.post).toHaveBeenCalledTimes(2);
    expect(httpService.post).toHaveBeenNthCalledWith(
      1,
      'https://localhost:8300/v1/sys/wrapping/unwrap',
      {},
      expect.objectContaining({
        headers: { 'X-Vault-Token': 'rotation-wrapping-token' },
      }),
    );
    expect(httpService.post).toHaveBeenNthCalledWith(
      2,
      'https://localhost:8300/v1/auth/approle/login',
      {
        role_id: 'rotation-role-id',
        secret_id: 'rotation-secret-id',
      },
      expect.any(Object),
    );
    service.onModuleDestroy();
  });
});
