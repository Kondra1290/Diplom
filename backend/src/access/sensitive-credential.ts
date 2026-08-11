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
  private readonly password: Buffer;
  private disposed = false;

  private constructor(username: Buffer, password: Buffer) {
    this.username = username;
    this.password = password;
  }

  static consume(secret: CredentialSecret): SensitiveCredential {
    if (!secret.username || !secret.password) {
      scrubCredentialSecret(secret);
      throw new ServiceUnavailableException(
        'Target credentials are missing from Vault',
      );
    }

    const username = Buffer.allocUnsafeSlow(
      Buffer.byteLength(secret.username, 'utf8'),
    );
    const password = Buffer.allocUnsafeSlow(
      Buffer.byteLength(secret.password, 'utf8'),
    );

    username.write(secret.username, 'utf8');
    password.write(secret.password, 'utf8');
    scrubCredentialSecret(secret);

    return new SensitiveCredential(username, password);
  }

  async withBasicAuthorization<T>(
    operation: (authorization: string) => Promise<T>,
  ): Promise<T> {
    this.assertAvailable();

    const combined = Buffer.allocUnsafeSlow(
      this.username.length + 1 + this.password.length,
    );
    this.username.copy(combined, 0);
    combined[this.username.length] = 0x3a;
    this.password.copy(combined, this.username.length + 1);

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

    let username = this.username.toString('utf8');
    let password = this.password.toString('utf8');

    try {
      return await operation(username, password);
    } finally {
      username = '';
      password = '';
    }
  }

  dispose(): void {
    if (this.disposed) {
      return;
    }

    this.username.fill(0);
    this.password.fill(0);
    this.disposed = true;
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
  secret.password = '';

  const mutable = secret as Partial<CredentialSecret>;
  delete mutable.username;
  delete mutable.password;
}
