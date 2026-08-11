import { ConfigService } from '@nestjs/config';
import { AxiosRequestConfig } from 'axios';

import { TargetMtlsHttpService } from './target-mtls-http.service';

const mockAxiosRequest =
  jest.fn<(configuration: AxiosRequestConfig) => Promise<unknown>>();

jest.mock('axios', () => ({
  __esModule: true,
  default: {
    request: (configuration: AxiosRequestConfig) => {
      void mockAxiosRequest(configuration);
      return Promise.resolve({});
    },
  },
}));

describe('TargetMtlsHttpService', () => {
  function createService(): TargetMtlsHttpService {
    const settings: Record<string, string> = {
      ACCESS_TARGET_ALLOWLIST: '192.168.56.11:8443',
      ACCESS_TARGET_CA_PATH: 'certs/ca-cert.pem',
      ACCESS_TARGET_CLIENT_CERT_PATH: 'certs/server-cert.pem',
      ACCESS_TARGET_CLIENT_KEY_PATH: 'certs/server-key.pem',
    };

    return new TargetMtlsHttpService({
      getOrThrow: jest.fn((name: string) => {
        const value = settings[name];

        if (!value) {
          throw new Error(`Missing ${name}`);
        }

        return value;
      }),
    } as unknown as ConfigService);
  }

  beforeEach(() => {
    mockAxiosRequest.mockReset();
  });

  it('always attaches a strict HTTPS agent and disables redirects', async () => {
    mockAxiosRequest.mockResolvedValue({ status: 200, headers: {}, data: {} });
    const service = createService();

    await service.request(new URL('https://192.168.56.11:8443/health'), {
      method: 'GET',
    });

    expect(mockAxiosRequest).toHaveBeenCalledWith(
      expect.objectContaining({
        url: 'https://192.168.56.11:8443/health',
        httpsAgent: expect.any(Object) as object,
        maxRedirects: 0,
        proxy: false,
      }),
    );
    service.onModuleDestroy();
  });

  it('rejects HTTP before making a network request', async () => {
    const service = createService();

    await expect(
      service.request(new URL('http://192.168.56.11:8443/health'), {
        method: 'GET',
      }),
    ).rejects.toThrow('must use HTTPS');
    expect(mockAxiosRequest).not.toHaveBeenCalled();
    service.onModuleDestroy();
  });
});
