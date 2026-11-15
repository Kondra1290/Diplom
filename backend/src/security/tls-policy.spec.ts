import { TLS12_AEAD_CIPHERS } from './tls-policy';

describe('TLS policy', () => {
  it('offers only forward-secret AEAD suites on permanent HTTPS contours', () => {
    const suites = TLS12_AEAD_CIPHERS.split(':');

    expect(suites.length).toBeGreaterThan(0);
    expect(suites.every((suite) => suite.startsWith('ECDHE-'))).toBe(true);
    expect(suites.every((suite) => /GCM|CHACHA20/.test(suite))).toBe(true);
    expect(suites.some((suite) => suite.includes('CBC'))).toBe(false);
    expect(suites.some((suite) => suite.startsWith('RSA-'))).toBe(false);
  });
});
