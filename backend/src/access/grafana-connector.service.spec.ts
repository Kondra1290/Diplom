import {
  BadGatewayException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { AxiosRequestConfig } from 'axios';

import { Resource } from '../resources/resource.entity';
import { GrafanaConnectorService } from './grafana-connector.service';
import { SensitiveCredential } from './sensitive-credential';
import { TargetMtlsHttpService } from './target-mtls-http.service';

describe('GrafanaConnectorService', () => {
  type TargetRequest = (
    target: URL,
    configuration: AxiosRequestConfig,
  ) => Promise<unknown>;

  const targetHttpService = {
    validateTarget: jest.fn<(target: URL) => void>(),
    request: jest.fn<TargetRequest>(),
  };
  const resource = {
    code: 'grafana',
    connectorType: 'grafana_basic_proxy',
    targetUrl: 'https://192.168.56.11:8443/grafana/',
  } as Resource;

  function createService(): GrafanaConnectorService {
    return new GrafanaConnectorService(
      targetHttpService as unknown as TargetMtlsHttpService,
    );
  }

  function createCredentials(): SensitiveCredential {
    return SensitiveCredential.consume({
      username: 'pm-broker-viewer',
      password: 'secret-value',
    });
  }

  beforeEach(() => {
    jest.resetAllMocks();
  });

  it('exchanges the Vault password for an opaque Grafana session cookie', async () => {
    const requestedUrls: string[] = [];
    let requestNumber = 0;
    targetHttpService.request.mockImplementation((target: URL) => {
      requestedUrls.push(target.toString());
      requestNumber += 1;

      return Promise.resolve(
        requestNumber === 1
          ? {
              status: 200,
              headers: {
                'set-cookie': ['grafana_session=opaque; Path=/grafana'],
              },
              data: Buffer.from('{"message":"Logged in"}'),
            }
          : {
              status: 200,
              headers: { 'content-type': 'application/json' },
              data: Buffer.from('{"login":"pm-broker-viewer"}'),
            },
      );
    });
    const credentials = createCredentials();

    const session = await createService().createSession(resource, credentials);
    credentials.dispose();

    expect(session.kind).toBe('grafana-cookie');
    expect(session.cookie.toString('utf8')).toBe('grafana_session=opaque');
    expect(requestedUrls[0]).toBe('https://192.168.56.11:8443/grafana/login');
    expect(requestedUrls[1]).toBe(
      'https://192.168.56.11:8443/grafana/api/user',
    );
    expect(session).not.toHaveProperty('password');
  });

  it('uses only the server-created cookie and ignores browser authorization', async () => {
    let forwardedHeaders: AxiosRequestConfig['headers'];
    targetHttpService.request.mockImplementation(
      (_target: URL, configuration: AxiosRequestConfig) => {
        forwardedHeaders = configuration.headers;
        return Promise.resolve({
          status: 200,
          headers: { 'content-type': 'text/html' },
          data: Buffer.from('<html></html>'),
        });
      },
    );

    await createService().proxy(
      resource,
      {
        kind: 'grafana-cookie',
        cookie: Buffer.from('grafana_session=opaque'),
      },
      {
        method: 'GET',
        path: 'dashboards',
        query: '',
        headers: { authorization: 'Bearer attacker-value' },
        body: undefined,
      },
    );

    const headers = forwardedHeaders as Record<string, string>;
    expect(headers.Cookie).toBe('grafana_session=opaque');
    expect(headers.Authorization).toBeUndefined();
  });

  it('rejects a target blocked by the generic mTLS transport', async () => {
    targetHttpService.validateTarget.mockImplementation(() => {
      throw new ServiceUnavailableException('Target blocked');
    });
    const credentials = createCredentials();

    await expect(
      createService().createSession(resource, credentials),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    credentials.dispose();
    expect(targetHttpService.request).not.toHaveBeenCalled();
  });

  it('converts rejected Grafana credentials to a gateway error', async () => {
    targetHttpService.request.mockResolvedValue({
      status: 401,
      headers: {},
      data: Buffer.alloc(0),
    });
    const credentials = createCredentials();

    await expect(
      createService().createSession(resource, credentials),
    ).rejects.toBeInstanceOf(BadGatewayException);
    credentials.dispose();
  });

  it('rotates the password through an authenticated server-side session', async () => {
    const requestedMethods: string[] = [];
    const requestedUrls: string[] = [];
    let requestNumber = 0;
    targetHttpService.request.mockImplementation(
      (target: URL, configuration: AxiosRequestConfig) => {
        requestNumber += 1;
        requestedMethods.push(String(configuration.method));
        requestedUrls.push(target.toString());

        if (requestNumber === 1 || requestNumber === 4) {
          return Promise.resolve({
            status: 200,
            headers: {
              'set-cookie': ['grafana_session=opaque; Path=/grafana'],
            },
            data: Buffer.from('{"message":"Logged in"}'),
          });
        }

        return Promise.resolve({
          status: 200,
          headers: { 'content-type': 'application/json' },
          data: Buffer.from('{}'),
        });
      },
    );
    const current = createCredentials();
    const replacement = SensitiveCredential.consume({
      username: 'pm-broker-viewer',
      password: 'replacement-secret',
    });

    await createService().rotateCredential(resource, current, replacement);
    current.dispose();
    replacement.dispose();

    expect(requestedUrls[2]).toBe(
      'https://192.168.56.11:8443/grafana/api/user/password',
    );
    expect(requestedMethods[2]).toBe('PUT');
    const requestCalls = targetHttpService.request.mock
      .calls as unknown as Array<[URL, AxiosRequestConfig]>;
    const rotationHeaders = requestCalls[2][1].headers as Record<
      string,
      string
    >;
    expect(rotationHeaders.Cookie).toBe('grafana_session=opaque');
    expect(rotationHeaders.Authorization).toBeUndefined();
    expect(requestedUrls[4]).toBe(
      'https://192.168.56.11:8443/grafana/api/user',
    );
  });
});
