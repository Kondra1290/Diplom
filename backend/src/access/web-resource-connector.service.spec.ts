import { ServiceUnavailableException } from '@nestjs/common';
import { AxiosRequestConfig } from 'axios';

import { Resource } from '../resources/resource.entity';
import { SensitiveCredential } from './sensitive-credential';
import { TargetMtlsHttpService } from './target-mtls-http.service';
import { WebResourceConnectorService } from './web-resource-connector.service';

describe('WebResourceConnectorService', () => {
  type TargetRequest = (
    target: URL,
    configuration: AxiosRequestConfig,
  ) => Promise<unknown>;

  const targetHttpService = {
    validateTarget: jest.fn<(target: URL) => void>(),
    request: jest.fn<TargetRequest>(),
  };

  beforeEach(() => {
    jest.resetAllMocks();
  });

  it('authenticates once through the generic mTLS transport', async () => {
    const service = new WebResourceConnectorService(
      targetHttpService as unknown as TargetMtlsHttpService,
    );
    let forwardedHeaders: AxiosRequestConfig['headers'];
    targetHttpService.request.mockImplementation(
      (_target: URL, configuration: AxiosRequestConfig) => {
        forwardedHeaders = configuration.headers;
        return Promise.resolve({
          status: 200,
          headers: { 'content-type': 'text/html; charset=utf-8' },
          data: Buffer.from('<h1>Protected resource</h1>'),
        });
      },
    );
    const credentials = SensitiveCredential.consume({
      username: 'service-user',
      password: 'secret-value',
    });

    const session = await service.createSession(
      {
        connectorType: 'http_basic',
        targetUrl: 'https://192.168.56.11:8443/test-app/',
      } as Resource,
      credentials,
    );
    credentials.dispose();

    expect(session.kind).toBe('static-content');
    expect(session.response.contentType).toContain('text/html');
    expect(session.response.body.toString('utf8')).toContain(
      'Protected resource',
    );
    expect(targetHttpService.validateTarget).toHaveBeenCalledWith(
      new URL('https://192.168.56.11:8443/test-app/'),
    );
    const requestHeaders = forwardedHeaders as Record<string, string>;
    expect(requestHeaders.Authorization).toMatch(/^Basic /);
    expect(session).not.toHaveProperty('credentials');
  });

  it('rejects a non-HTTPS target before connecting', async () => {
    const service = new WebResourceConnectorService(
      targetHttpService as unknown as TargetMtlsHttpService,
    );
    targetHttpService.validateTarget.mockImplementation(() => {
      throw new ServiceUnavailableException('HTTPS required');
    });
    const credentials = SensitiveCredential.consume({
      username: 'service-user',
      password: 'secret-value',
    });

    await expect(
      service.createSession(
        {
          connectorType: 'http_basic',
          targetUrl: 'http://192.168.56.11:8080/test-app/',
        } as Resource,
        credentials,
      ),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    credentials.dispose();
    expect(targetHttpService.request).not.toHaveBeenCalled();
  });
});
