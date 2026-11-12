import { BadRequestException } from '@nestjs/common';

import { ConnectorProfileRegistryService } from './connector-profile-registry.service';

describe('ConnectorProfileRegistryService', () => {
  const registry = new ConnectorProfileRegistryService();

  it('publishes a configurable profile without executable code', () => {
    const profiles = registry.list();

    expect(profiles).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: 'generic-json-cookie-v1',
          connectorType: 'form_cookie_proxy',
          supportedConnectorTypes: ['demo_cookie_proxy', 'form_cookie_proxy'],
          configurable: true,
          supportsResourceActivityAudit: true,
        }),
      ]),
    );
    expect(
      profiles.filter((profile) => profile.code.includes('json-cookie')),
    ).toHaveLength(1);
  });

  it('uses the configurable JSON + Cookie profile for the demo connector', () => {
    expect(registry.defaultCode('demo_cookie_proxy')).toBe(
      'generic-json-cookie-v1',
    );
    expect(
      registry.normalize('generic-json-cookie-v1', 'demo_cookie_proxy', {}),
    ).toEqual({
      profileCode: 'generic-json-cookie-v1',
      config: {
        loginPath: 'api/login',
        verificationPath: 'api/me',
        logoutPath: 'api/logout',
        usernameField: 'username',
        passwordField: 'password',
        sessionCookieNames: ['demo_session'],
        allowedPathPrefixes: ['/'],
        allowedMethods: ['GET', 'HEAD', 'POST'],
      },
    });
  });

  it('normalizes and allowlists generic connector settings', () => {
    expect(
      registry.normalize('generic-json-cookie-v1', 'form_cookie_proxy', {
        loginPath: '/api/login',
        verificationPath: 'api/me',
        logoutPath: 'api/logout',
        usernameField: 'user',
        passwordField: 'password',
        sessionCookieNames: ['session_id'],
        allowedPathPrefixes: ['/', '/api/reports'],
        allowedMethods: ['get', 'POST', 'GET'],
      }),
    ).toEqual({
      profileCode: 'generic-json-cookie-v1',
      config: {
        loginPath: 'api/login',
        verificationPath: 'api/me',
        logoutPath: 'api/logout',
        usernameField: 'user',
        passwordField: 'password',
        sessionCookieNames: ['session_id'],
        allowedPathPrefixes: ['/', '/api/reports'],
        allowedMethods: ['GET', 'POST'],
      },
    });
  });

  it('rejects executable or unsafe profile extensions', () => {
    expect(() =>
      registry.normalize('generic-json-cookie-v1', 'form_cookie_proxy', {
        loginPath: '../login',
        verificationPath: 'api/me',
        usernameField: 'user',
        passwordField: 'password',
        sessionCookieNames: ['session_id'],
        allowedPathPrefixes: ['/'],
        allowedMethods: ['GET'],
        script: 'return fetch(secret)',
      }),
    ).toThrow(BadRequestException);
  });

  it('publishes a non-configurable SSH broker profile', () => {
    expect(registry.defaultCode('ssh_broker')).toBe('ssh-v1');
    expect(registry.normalize('ssh-v1', 'ssh_broker', {})).toEqual({
      profileCode: 'ssh-v1',
      config: {},
    });
    expect(registry.get('ssh-v1')).toMatchObject({
      connectorType: 'ssh_broker',
      configurable: false,
      supportsCredentialRotation: false,
      supportsResourceActivityAudit: true,
    });
  });
});
