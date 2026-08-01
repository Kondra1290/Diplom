import {
  BadGatewayException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import axios from 'axios';

import { Resource } from '../resources/resource.entity';
import { GrafanaConnectorService } from './grafana-connector.service';

jest.mock('axios', () => ({
  __esModule: true,
  default: {
    request: jest.fn(),
  },
}));

describe('GrafanaConnectorService', () => {
  const mockedAxios = jest.mocked(axios);
  const resource = {
    code: 'grafana',
    connectorType: 'grafana_basic_proxy',
    targetUrl: 'http://192.168.56.11:3000/',
  } as Resource;
  const credentials = {
    username: 'pm-broker-viewer',
    password: 'secret-value',
  };

  function createService(): GrafanaConnectorService {
    return new GrafanaConnectorService({
      get: jest.fn().mockReturnValue('192.168.56.11:8080,192.168.56.11:3000'),
    } as unknown as ConfigService);
  }

  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('verifies credentials through the allowlisted Grafana API', async () => {
    mockedAxios.request.mockResolvedValue({
      status: 200,
      headers: { 'content-type': 'application/json' },
      data: Buffer.from('{"login":"pm-broker-viewer"}'),
    });

    await expect(
      createService().verifyAccess(resource, credentials),
    ).resolves.toBeUndefined();
    expect(mockedAxios.request.mock.calls[0][0].url).toBe(
      'http://192.168.56.11:3000/api/user',
    );
    const requestHeaders = mockedAxios.request.mock.calls[0][0]
      .headers as Record<string, unknown>;
    expect(typeof requestHeaders.Authorization).toBe('string');
    expect(String(requestHeaders.Authorization)).toMatch(/^Basic /);
  });

  it('never forwards a browser supplied Authorization header', async () => {
    mockedAxios.request.mockResolvedValue({
      status: 200,
      headers: { 'content-type': 'text/html' },
      data: Buffer.from('<html></html>'),
    });

    await createService().proxy(resource, credentials, {
      method: 'GET',
      path: 'dashboards',
      query: '',
      headers: { authorization: 'Bearer attacker-value' },
      body: undefined,
    });

    const headers = mockedAxios.request.mock.calls[0][0].headers as Record<
      string,
      string
    >;
    expect(headers.Authorization).not.toContain('attacker-value');
  });

  it('rejects Grafana outside the outbound allowlist', async () => {
    const blocked = {
      ...resource,
      targetUrl: 'http://127.0.0.1:8300/',
    } as Resource;

    await expect(
      createService().verifyAccess(blocked, credentials),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    expect(mockedAxios.request.mock.calls).toHaveLength(0);
  });

  it('converts rejected Grafana credentials to a gateway error', async () => {
    mockedAxios.request.mockResolvedValue({
      status: 401,
      headers: {},
      data: Buffer.alloc(0),
    });

    await expect(
      createService().verifyAccess(resource, credentials),
    ).rejects.toBeInstanceOf(BadGatewayException);
  });
});
