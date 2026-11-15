import {
  extractTrustedDeviceId,
  renderGrantSubmissionPage,
  resolveUserLoginUrl,
} from './trusted-device-auth.server';

describe('extractTrustedDeviceId', () => {
  it('extracts and normalizes a device UUID from a URI SAN', () => {
    expect(
      extractTrustedDeviceId({
        subjectaltname:
          'DNS:ignored.example, URI:urn:pam:device:550E8400-E29B-41D4-A716-446655440000',
      }),
    ).toBe('550e8400-e29b-41d4-a716-446655440000');
  });

  it.each([
    undefined,
    'URI:urn:pam:user:alice',
    'URI:urn:pam:device:not-a-uuid',
    'URI:urn:pam:device:550e8400-e29b-01d4-a716-446655440000',
  ])('rejects an absent or invalid device SAN: %s', (subjectaltname) => {
    expect(extractTrustedDeviceId({ subjectaltname })).toBeUndefined();
  });
});

describe('resolveUserLoginUrl', () => {
  it('keeps the grant on the loopback hostname used for the device request', () => {
    expect(
      resolveUserLoginUrl(
        'https://192.168.56.1:3000/ldap/device-login',
        '127.0.0.1:3445',
        '127.0.0.1',
      ).toString(),
    ).toBe('https://127.0.0.1:3000/ldap/device-login');
  });

  it('does not trust a forwarded host from a non-loopback client', () => {
    expect(
      resolveUserLoginUrl(
        'https://192.168.56.1:3000/ldap/device-login',
        'attacker.example:3445',
        '192.168.56.106',
      ).toString(),
    ).toBe('https://192.168.56.1:3000/ldap/device-login');
  });
});

describe('renderGrantSubmissionPage', () => {
  it('submits the one-time grant in a POST body without putting it in the URL', () => {
    const grant = 'A'.repeat(43);
    const page = renderGrantSubmissionPage(
      new URL('https://localhost:3000/ldap/device-login'),
      grant,
      'test-nonce',
    );

    expect(page).toContain('method="post"');
    expect(page).toContain('action="https://localhost:3000/ldap/device-login"');
    expect(page).toContain(`name="grant" value="${grant}"`);
    expect(page).not.toContain(`/ldap/device-login?`);
    expect(page).toContain('script nonce="test-nonce"');
  });
});
