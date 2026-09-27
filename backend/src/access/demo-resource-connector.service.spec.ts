import { Resource } from '../resources/resource.entity';
import { AxiosRequestConfig } from 'axios';
import { DemoResourceConnectorService } from './demo-resource-connector.service';
import { ConnectorProfileRegistryService } from './connector-profile-registry.service';
import { SensitiveCredential } from './sensitive-credential';
import { TargetMtlsHttpService } from './target-mtls-http.service';

describe('DemoResourceConnectorService', () => {
  type TargetRequest = (
    target: URL,
    configuration: AxiosRequestConfig,
  ) => Promise<unknown>;

  const targetHttpService = {
    validateTarget: jest.fn<(target: URL) => void>(),
    request: jest.fn<TargetRequest>(),
  };
  const resource = {
    code: 'test-app',
    connectorType: 'demo_cookie_proxy',
    connectorProfileCode: 'generic-json-cookie-v1',
    connectorConfig: {
      loginPath: 'api/login',
      verificationPath: 'api/me',
      logoutPath: 'api/logout',
      usernameField: 'username',
      passwordField: 'password',
      sessionCookieNames: ['demo_session'],
      allowedPathPrefixes: ['/'],
      allowedMethods: ['GET', 'HEAD', 'POST'],
    },
    targetUrl: 'https://192.168.56.11:8443/test-app/',
  } as Resource;

  beforeEach(() => {
    jest.clearAllMocks();
  });

  function createService(): DemoResourceConnectorService {
    return new DemoResourceConnectorService(
      targetHttpService as unknown as TargetMtlsHttpService,
      new ConnectorProfileRegistryService(),
    );
  }

  it('exchanges credentials for a cookie and verifies the session', async () => {
    const requestedUrls: string[] = [];
    const requestedHeaders: AxiosRequestConfig['headers'][] = [];
    let requestNumber = 0;
    targetHttpService.request.mockImplementation(
      (target: URL, configuration: AxiosRequestConfig) => {
        requestedUrls.push(target.toString());
        requestedHeaders.push(configuration.headers);
        requestNumber += 1;

        return Promise.resolve(
          requestNumber === 1
            ? {
                status: 201,
                headers: {
                  'set-cookie': [
                    'demo_session=opaque; HttpOnly; SameSite=Strict; Path=/test-app/',
                  ],
                },
                data: Buffer.from('{"status":"created"}'),
              }
            : {
                status: 200,
                headers: { 'content-type': 'application/json' },
                data: Buffer.from('{"username":"demo-test"}'),
              },
        );
      },
    );
    const raw = { username: 'demo-test', password: 'secret-value' };
    const credentials = SensitiveCredential.consume(raw);

    const session = await createService().createSession(resource, credentials);

    expect(session.kind).toBe('demo-cookie');
    expect(session.cookie.toString('utf8')).toBe('demo_session=opaque');
    expect(raw).not.toHaveProperty('password');
    expect(requestedUrls[1]).toBe('https://192.168.56.11:8443/test-app/api/me');
    expect((requestedHeaders[1] as Record<string, string>).Cookie).toBe(
      'demo_session=opaque',
    );
    credentials.dispose();
    session.cookie.fill(0);
  });

  it('proxies a safe action with only the opaque upstream cookie', async () => {
    let requestedUrl = '';
    let requestedConfiguration: AxiosRequestConfig | undefined;
    targetHttpService.request.mockImplementation(
      (target: URL, configuration: AxiosRequestConfig) => {
        requestedUrl = target.toString();
        requestedConfiguration = configuration;
        return Promise.resolve({
          status: 200,
          headers: { 'content-type': 'application/json; charset=utf-8' },
          data: Buffer.from('{"actionCount":1}'),
        });
      },
    );
    const session = {
      kind: 'demo-cookie' as const,
      cookie: Buffer.from('demo_session=opaque'),
    };

    const response = await createService().proxy(resource, session, {
      method: 'POST',
      path: 'api/action',
      query: '',
      headers: { accept: 'application/json' },
      body: undefined,
    });

    expect(response.status).toBe(200);
    expect(response.body.toString('utf8')).toContain('actionCount');
    expect(requestedUrl).toBe('https://192.168.56.11:8443/test-app/api/action');
    expect(requestedConfiguration?.method).toBe('POST');
    expect(
      (requestedConfiguration?.headers as Record<string, string>).Cookie,
    ).toBe('demo_session=opaque');
    session.cookie.fill(0);
  });

  it('performs upstream logout without exposing the cookie', async () => {
    let requestedUrl = '';
    let requestedConfiguration: AxiosRequestConfig | undefined;
    targetHttpService.request.mockImplementation(
      (target: URL, configuration: AxiosRequestConfig) => {
        requestedUrl = target.toString();
        requestedConfiguration = configuration;
        return Promise.resolve({
          status: 200,
          headers: { 'content-type': 'application/json' },
          data: Buffer.from('{"status":"logged_out"}'),
        });
      },
    );
    const session = {
      kind: 'demo-cookie' as const,
      cookie: Buffer.from('demo_session=opaque'),
    };

    await createService().closeSession(resource, session);

    expect(requestedUrl).toBe('https://192.168.56.11:8443/test-app/api/logout');
    expect(requestedConfiguration?.method).toBe('POST');
    expect(
      (requestedConfiguration?.headers as Record<string, string>).Cookie,
    ).toBe('demo_session=opaque');
    session.cookie.fill(0);
  });

  it('keeps the rotation body intact until the asynchronous request completes', async () => {
    let requestNumber = 0;
    let rotationPayload: Record<string, string> | undefined;
    let rotationBuffer: Buffer | undefined;
    targetHttpService.request.mockImplementation(
      (_target: URL, configuration: AxiosRequestConfig) => {
        requestNumber += 1;

        if (requestNumber === 1) {
          rotationBuffer = configuration.data as Buffer;
          return new Promise((resolve) => {
            queueMicrotask(() => {
              rotationPayload = JSON.parse(
                (configuration.data as Buffer).toString('utf8'),
              ) as Record<string, string>;
              resolve({ status: 200, headers: {}, data: Buffer.from('{}') });
            });
          });
        }

        if (requestNumber === 2) {
          return Promise.resolve({
            status: 201,
            headers: {
              'set-cookie': ['demo_session=opaque; Path=/test-app/'],
            },
            data: Buffer.from('{}'),
          });
        }

        return Promise.resolve({
          status: 200,
          headers: { 'content-type': 'application/json' },
          data: Buffer.from('{}'),
        });
      },
    );
    const current = SensitiveCredential.consume({
      username: 'demo-test',
      password: 'current-secret',
    });
    const replacement = SensitiveCredential.consume({
      username: 'demo-test',
      password: 'replacement-secret-value',
    });

    await createService().rotateCredential(resource, current, replacement);
    current.dispose();
    replacement.dispose();

    expect(rotationPayload).toEqual({
      username: 'demo-test',
      currentPassword: 'current-secret',
      newPassword: 'replacement-secret-value',
    });
    expect(rotationBuffer?.every((value) => value === 0)).toBe(true);
  });
});
