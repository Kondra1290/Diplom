import { SensitiveCredential } from './sensitive-credential';

describe('SensitiveCredential', () => {
  it('scrubs the Vault response immediately and disposes its buffers', async () => {
    const raw = {
      username: 'service-user',
      password: 'secret-value',
    };
    const credential = SensitiveCredential.consume(raw);

    expect(raw).not.toHaveProperty('username');
    expect(raw).not.toHaveProperty('password');

    await expect(
      credential.withBasicAuthorization((authorization) => {
        expect(authorization).toMatch(/^Basic /);
        return Promise.resolve('ok');
      }),
    ).resolves.toBe('ok');

    credential.dispose();

    await expect(
      credential.withBasicAuthorization(() => Promise.resolve('unexpected')),
    ).rejects.toThrow('already been disposed');
  });
});
