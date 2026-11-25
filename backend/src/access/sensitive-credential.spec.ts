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

  it('provides an SSH private key and scrubs the Vault response', async () => {
    const raw = {
      username: 'petrov',
      privateKey:
        '-----BEGIN OPENSSH PRIVATE KEY-----\nkey\n-----END OPENSSH PRIVATE KEY-----',
      publicKey: 'ssh-ed25519 AAAA petrov',
      publicKeyFingerprint: 'SHA256:test',
    };
    const credential = SensitiveCredential.consume(raw);

    expect(raw).not.toHaveProperty('username');
    expect(raw).not.toHaveProperty('privateKey');
    expect(raw).not.toHaveProperty('publicKey');
    expect(raw).not.toHaveProperty('publicKeyFingerprint');

    await expect(
      credential.withSshAuthentication((authentication) => {
        expect(authentication.username).toBe('petrov');
        expect(authentication.password).toBeUndefined();
        expect(authentication.privateKey?.toString('utf8')).toContain(
          'OPENSSH PRIVATE KEY',
        );
        return Promise.resolve('connected');
      }),
    ).resolves.toBe('connected');

    credential.dispose();
  });

  it('rejects an ambiguous Vault secret containing password and private key', () => {
    expect(() =>
      SensitiveCredential.consume({
        username: 'petrov',
        password: 'password',
        privateKey: 'private-key',
      }),
    ).toThrow('Target credentials are missing from Vault');
  });
});
