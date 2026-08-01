import { ServiceUnavailableException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import axios from 'axios';

import { Resource } from '../resources/resource.entity';
import { WebResourceConnectorService } from './web-resource-connector.service';

jest.mock('axios', () => ({
  __esModule: true,
  default: {
    request: jest.fn(),
  },
}));

describe('WebResourceConnectorService', () => {
  const mockedAxios = jest.mocked(axios);

  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('authenticates only to an allowlisted target without returning credentials', async () => {
    const service = new WebResourceConnectorService({
      get: jest.fn().mockReturnValue('192.168.56.11:8080'),
    } as unknown as ConfigService);
    mockedAxios.request.mockResolvedValue({
      status: 200,
      headers: { 'content-type': 'text/html; charset=utf-8' },
      data: Buffer.from('<h1>Protected resource</h1>'),
    });

    const response = await service.fetchResource(
      {
        connectorType: 'http_basic',
        targetUrl: 'http://192.168.56.11:8080/test-app/',
      } as Resource,
      { username: 'service-user', password: 'secret-value' },
    );

    expect(response.contentType).toContain('text/html');
    expect(response.body.toString('utf8')).toContain('Protected resource');
    expect(mockedAxios.request.mock.calls).toHaveLength(1);
    const requestConfiguration = mockedAxios.request.mock.calls[0][0];
    const requestHeaders = requestConfiguration.headers as Record<
      string,
      string
    >;
    expect(requestConfiguration.url).toBe(
      'http://192.168.56.11:8080/test-app/',
    );
    expect(requestHeaders.Authorization).toMatch(/^Basic /);
    expect(response).not.toHaveProperty('credentials');
  });

  it('rejects a target outside ACCESS_TARGET_ALLOWLIST before connecting', async () => {
    const service = new WebResourceConnectorService({
      get: jest.fn().mockReturnValue('192.168.56.11:8080'),
    } as unknown as ConfigService);

    await expect(
      service.fetchResource(
        {
          connectorType: 'http_basic',
          targetUrl: 'http://127.0.0.1:8300/v1/sys/health',
        } as Resource,
        { username: 'service-user', password: 'secret-value' },
      ),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    expect(mockedAxios.request.mock.calls).toHaveLength(0);
  });
});
