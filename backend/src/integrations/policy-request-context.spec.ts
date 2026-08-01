import {
  createPolicyRequestContext,
  normalizeClientIp,
} from './policy-request-context';

describe('policy request context', () => {
  it('normalizes IPv4-mapped addresses', () => {
    expect(normalizeClientIp('::ffff:192.168.56.1')).toBe('192.168.56.1');
  });

  it('uses a backend-generated RFC3339 timestamp', () => {
    expect(
      createPolicyRequestContext('::1', new Date('2026-07-31T09:00:00.000Z')),
    ).toEqual({
      ip_address: '::1',
      requested_at: '2026-07-31T09:00:00.000Z',
    });
  });

  it('fails closed with an explicit unknown address', () => {
    expect(normalizeClientIp()).toBe('unknown');
  });
});
