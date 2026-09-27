import { AxiosRequestConfig } from 'axios';

import { Resource } from '../resources/resource.entity';
import { ConnectorProfileRegistryService } from './connector-profile-registry.service';
import { FormCookieConnectorService } from './form-cookie-connector.service';
import { SensitiveCredential } from './sensitive-credential';
import { TargetMtlsHttpService } from './target-mtls-http.service';

describe('FormCookieConnectorService', () => {
  type TargetRequest = (
    target: URL,
    configuration: AxiosRequestConfig,
  ) => Promise<unknown>;

  const targetHttpService = {
    validateTarget: jest.fn<(target: URL) => void>(),
    request: jest.fn<TargetRequest>(),
  };
  const resource = {
    code: 'reports',
    connectorType: 'form_cookie_proxy',
    connectorProfileCode: 'generic-json-cookie-v1',
    connectorConfig: {
      loginPath: 'api/login',
      verificationPath: 'api/me',
      logoutPath: 'api/logout',
      usernameField: 'user',
      passwordField: 'secret',
      sessionCookieNames: ['reports_session'],
      allowedPathPrefixes: ['/', '/api/reports'],
      allowedMethods: ['GET', 'HEAD', 'POST'],
    },
    targetUrl: 'https://192.168.56.11:8443/reports/',
  } as Resource;

  beforeEach(() => jest.clearAllMocks());

  function createService(): FormCookieConnectorService {
    return new FormCookieConnectorService(
      targetHttpService as unknown as TargetMtlsHttpService,
      new ConnectorProfileRegistryService(),
    );
  }

  it('exchanges credentials for only an allowlisted server-side cookie', async () => {
    const configurations: AxiosRequestConfig[] = [];
    let loginPayload: Record<string, string> | undefined;
    targetHttpService.request
      .mockImplementationOnce(
        (_target: URL, configuration: AxiosRequestConfig) => {
          configurations.push(configuration);
          loginPayload = JSON.parse(
            (configuration.data as Buffer).toString('utf8'),
          ) as Record<string, string>;
          return Promise.resolve({
            status: 200,
            headers: {
              'set-cookie': [
                'reports_session=opaque; HttpOnly; Secure',
                'tracking=forbidden; Secure',
              ],
            },
            data: Buffer.from('{}'),
          });
        },
      )
      .mockImplementationOnce(
        (_target: URL, configuration: AxiosRequestConfig) => {
          configurations.push(configuration);
          return Promise.resolve({
            status: 200,
            headers: { 'content-type': 'application/json' },
            data: Buffer.from('{}'),
          });
        },
      );
    const secret = { username: 'service-user', password: 'secret-value' };
    const credentials = SensitiveCredential.consume(secret);

    const session = await createService().createSession(resource, credentials);

    expect(session.cookie.toString('utf8')).toBe('reports_session=opaque');
    expect(secret).not.toHaveProperty('password');
    expect(loginPayload).toEqual({
      user: 'service-user',
      secret: 'secret-value',
    });
    expect((configurations[1].headers as Record<string, string>).Cookie).toBe(
      'reports_session=opaque',
    );
    credentials.dispose();
    session.cookie.fill(0);
  });

  it('strips browser authorization headers on allowlisted routes', async () => {
    let configuration: AxiosRequestConfig | undefined;
    targetHttpService.request.mockImplementation(
      (_target: URL, request: AxiosRequestConfig) => {
        configuration = request;
        return Promise.resolve({
          status: 200,
          headers: { 'content-type': 'application/json' },
          data: Buffer.from('{"ok":true}'),
        });
      },
    );

    await createService().proxy(
      resource,
      { kind: 'form-cookie', cookie: Buffer.from('reports_session=opaque') },
      {
        method: 'GET',
        path: 'api/reports/monthly',
        query: 'year=2026',
        headers: {
          authorization: 'Bearer browser-secret',
          cookie: 'browser_cookie=forbidden',
          accept: 'application/json',
        },
        body: undefined,
      },
      '11111111-1111-4111-8111-111111111111',
    );

    const headers = configuration?.headers as Record<string, string>;
    expect(headers.Cookie).toBe('reports_session=opaque');
    expect(headers).not.toHaveProperty('Authorization');
    expect(headers.Cookie).not.toContain('browser_cookie');
  });
});
