import { createPolicyRequestContext } from './policy-request-context';

describe('policy request context', () => {
  it('uses a backend-generated RFC3339 timestamp', () => {
    expect(
      createPolicyRequestContext(new Date('2026-07-31T09:00:00.000Z')),
    ).toEqual({
      requested_at: '2026-07-31T09:00:00.000Z',
    });
  });
});
