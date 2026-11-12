import {
  TRUSTED_USER_PORTAL_CIPHERS,
  TRUSTED_USER_PORTAL_SIGNATURE_ALGORITHMS,
  userPortalUrl,
} from './trusted-user-portal';

describe('userPortalUrl', () => {
  it('uses a unique mTLS port without changing the trusted hostname or path', () => {
    expect(
      userPortalUrl(
        new URL('https://localhost:3000/ldap/device-login'),
        49152,
      ).toString(),
    ).toBe('https://localhost:49152/ldap/device-login');
  });

  it('preserves the configured host used by a remote workstation', () => {
    expect(
      userPortalUrl(
        new URL('https://192.168.56.1:3000/ldap/device-login'),
        49153,
      ).toString(),
    ).toBe('https://192.168.56.1:49153/ldap/device-login');
  });
});

describe('trusted user portal TLS compatibility', () => {
  it('prefers SHA-256 while retaining isolated legacy CSP client authentication', () => {
    expect(TRUSTED_USER_PORTAL_SIGNATURE_ALGORITHMS).toBe(
      'rsa_pkcs1_sha256:rsa_pkcs1_sha1',
    );
    expect(TRUSTED_USER_PORTAL_CIPHERS).toContain('AES256-GCM-SHA384');
    expect(TRUSTED_USER_PORTAL_CIPHERS).toContain('@SECLEVEL=0');
  });
});
