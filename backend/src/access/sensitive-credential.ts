import { Buffer } from 'node:buffer';

import { ServiceUnavailableException } from '@nestjs/common';

import { CredentialSecret } from '../integrations/vault.service';

/**
 * Keeps target credentials in explicitly wipeable buffers for the shortest
 * possible time. JavaScript strings returned by Vault cannot be guaranteed to
 * be overwritten, so the source object is scrubbed immediately after copying.
 */
export class SensitiveCredential {
  private readonly username: Buffer;
  private readonly secret: Buffer;
  private readonly passphrase?: Buffer;
  private readonly authenticationType: 'password' | 'private-key';
  private disposed = false;

  private constructor(
    username: Buffer,
    secret: Buffer,
    authenticationType: 'password' | 'private-key',
    passphrase?: Buffer,
  ) {
    this.username = username;
    this.secret = secret;
    this.authenticationType = authenticationType;
    this.passphrase = passphrase;
  }

  static consume(secret: CredentialSecret): SensitiveCredential {
    const hasPassword =
      typeof secret.password === 'string' && secret.password.length > 0;
    const hasPrivateKey =
      typeof secret.privateKey === 'string' && secret.privateKey.length > 0;

    if (!secret.username || hasPassword === hasPrivateKey) {
      scrubCredentialSecret(secret);
      throw new ServiceUnavailableException(
        'Target credentials are missing from Vault',
      );
    }

    const username = Buffer.allocUnsafeSlow(
      Buffer.byteLength(secret.username, 'utf8'),
    );
    const secretValue = hasPrivateKey ? secret.privateKey! : secret.password!;
    const secretBuffer = Buffer.allocUnsafeSlow(
      Buffer.byteLength(secretValue, 'utf8'),
    );
    const passphrase = secret.passphrase
      ? Buffer.from(secret.passphrase, 'utf8')
      : undefined;

    username.write(secret.username, 'utf8');
    secretBuffer.write(secretValue, 'utf8');
    scrubCredentialSecret(secret);

    return new SensitiveCredential(
      username,
      secretBuffer,
      hasPrivateKey ? 'private-key' : 'password',
      passphrase,
    );
  }

  async withBasicAuthorization<T>(
    operation: (authorization: string) => Promise<T>,
  ): Promise<T> {
    this.assertAvailable();
    this.assertPasswordCredential();

    const combined = Buffer.allocUnsafeSlow(
      this.username.length + 1 + this.secret.length,
    );
    this.username.copy(combined, 0);
    combined[this.username.length] = 0x3a;
    this.secret.copy(combined, this.username.length + 1);

    let encoded = combined.toString('base64');
    let authorization = `Basic ${encoded}`;

    try {
      return await operation(authorization);
    } finally {
      combined.fill(0);
      encoded = '';
      authorization = '';
    }
  }

  async withPlaintext<T>(
    operation: (username: string, password: string) => Promise<T>,
  ): Promise<T> {
    this.assertAvailable();
    this.assertPasswordCredential();

    let username = this.username.toString('utf8');
    let password = this.secret.toString('utf8');

    try {
      return await operation(username, password);
    } finally {
      username = '';
      password = '';
    }
  }

  async withSshAuthentication<T>(
    operation: (authentication: {
      username: string;
      password?: string;
      privateKey?: Buffer;
      passphrase?: string;
    }) => Promise<T>,
  ): Promise<T> {
    this.assertAvailable();

    let username = this.username.toString('utf8');
    let password: string | undefined;
    let passphrase: string | undefined;
    let privateKey: Buffer | undefined;

    if (this.authenticationType === 'password') {
      password = this.secret.toString('utf8');
    } else {
      privateKey = Buffer.allocUnsafeSlow(this.secret.length);
      this.secret.copy(privateKey);
      passphrase = this.passphrase?.toString('utf8');
    }

    try {
      return await operation({ username, password, privateKey, passphrase });
    } finally {
      username = '';
      password = undefined;
      passphrase = undefined;
      privateKey?.fill(0);
    }
  }

  dispose(): void {
    if (this.disposed) {
      return;
    }

    this.username.fill(0);
    this.secret.fill(0);
    this.passphrase?.fill(0);
    this.disposed = true;
  }

  private assertPasswordCredential(): void {
    if (this.authenticationType !== 'password') {
      throw new ServiceUnavailableException(
        'Password credentials are required for this connector',
      );
    }
  }

  private assertAvailable(): void {
    if (this.disposed) {
      throw new Error('Sensitive credential has already been disposed');
    }
  }
}

export function scrubCredentialSecret(secret?: CredentialSecret): void {
  if (!secret) {
    return;
  }

  secret.username = '';
  if (typeof secret.password === 'string') secret.password = '';
  if (typeof secret.privateKey === 'string') secret.privateKey = '';
  if (typeof secret.passphrase === 'string') secret.passphrase = '';
  if (typeof secret.publicKey === 'string') secret.publicKey = '';
  if (typeof secret.publicKeyFingerprint === 'string') {
    secret.publicKeyFingerprint = '';
  }

  const mutable = secret as Partial<CredentialSecret>;
  delete mutable.username;
  delete mutable.password;
  delete mutable.privateKey;
  delete mutable.passphrase;
  delete mutable.publicKey;
  delete mutable.publicKeyFingerprint;
}
