import { ConfigService } from '@nestjs/config';

import { Resource } from '../resources/resource.entity';
import { MailResourceConnectorService } from './mail-resource-connector.service';
import { SensitiveCredential } from './sensitive-credential';
import { disposeTargetSessionState } from './target-session-state';

describe('MailResourceConnectorService', () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    jest.restoreAllMocks();
  });

  function service(): MailResourceConnectorService {
    return new MailResourceConnectorService({
      get: jest.fn((name: string, fallback?: string) => {
        const values: Record<string, string> = {
          MICROSOFT_TENANT_ID: 'organizations',
          MICROSOFT_CLIENT_ID: 'client-id',
          MICROSOFT_CLIENT_SECRET: 'client-secret',
          MAIL_GRAPH_TIMEOUT_MS: '15000',
          MAIL_MAX_ATTACHMENT_BYTES: '10485760',
        };
        return values[name] ?? fallback;
      }),
    } as unknown as ConfigService);
  }

  function resource(targetUrl = 'https://graph.microsoft.com/v1.0/'): Resource {
    return {
      connectorType: 'mail_broker',
      targetUrl,
    } as Resource;
  }

  it('exchanges a refresh token and verifies the registered mailbox', async () => {
    const fetchMock = jest
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            access_token: 'access-token',
            refresh_token: 'rotated-refresh-token',
            expires_in: 3600,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            displayName: 'Test User',
            mail: 'user@example.com',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );
    global.fetch = fetchMock as typeof fetch;
    const credential = SensitiveCredential.consume({
      username: 'user@example.com',
      password: 'refresh-token',
    });

    const session = await service().createSession(resource(), credential);

    expect(session.mailbox).toBe('user@example.com');
    expect(session.displayName).toBe('Test User');
    expect(session.accessToken.toString()).toBe('access-token');
    expect(session.refreshToken.toString()).toBe('rotated-refresh-token');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    credential.dispose();
    await disposeTargetSessionState(session);
    expect([...session.accessToken]).toEqual(expect.arrayContaining([0]));
  });

  it('rejects a mailbox that differs from the Microsoft identity', async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ access_token: 'token', expires_in: 3600 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ mail: 'another@example.com' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      ) as typeof fetch;
    const credential = SensitiveCredential.consume({
      username: 'user@example.com',
      password: 'refresh-token',
    });

    await expect(
      service().createSession(resource(), credential),
    ).rejects.toThrow('does not match');
    credential.dispose();
  });

  it('accepts only the fixed Microsoft Graph v1 endpoint', async () => {
    const credential = SensitiveCredential.consume({
      username: 'user@example.com',
      password: 'refresh-token',
    });

    await expect(
      service().createSession(
        resource('https://graph.microsoft.com/v1.0/users'),
        credential,
      ),
    ).rejects.toThrow('accepts only');
    credential.dispose();
  });
});
