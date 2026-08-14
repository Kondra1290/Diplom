import { randomBytes } from 'node:crypto';

import {
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Client } from 'ldapts';

import {
  SensitiveCredential,
  scrubCredentialSecret,
} from '../access/sensitive-credential';
import { VaultRotationService } from '../integrations/vault-rotation.service';
import { CredentialSecret, VaultService } from '../integrations/vault.service';
import { LdapService } from '../ldap/ldap.service';

const PASSWORD_MODIFY_OID = '1.3.6.1.4.1.4203.1.11.1';

@Injectable()
export class LdapManagementCredentialService
  implements OnModuleInit, OnModuleDestroy
{
  private readonly logger = new Logger(LdapManagementCredentialService.name);
  private readonly mount: string;
  private readonly path: string;
  private readonly expectedBindDn: string;
  private readonly rotationEnabled: boolean;
  private readonly rotateOnStartup: boolean;
  private readonly rotationIntervalMilliseconds: number;
  private operationQueue: Promise<void> = Promise.resolve();
  private rotationTimer?: NodeJS.Timeout;
  private startupRotationTimer?: NodeJS.Timeout;

  constructor(
    configService: ConfigService,
    private readonly ldapService: LdapService,
    private readonly vaultService: VaultService,
    private readonly vaultRotationService: VaultRotationService,
  ) {
    this.mount = configService.get<string>(
      'LDAP_MANAGEMENT_VAULT_MOUNT',
      'secret',
    );
    this.path = configService.get<string>(
      'LDAP_MANAGEMENT_VAULT_PATH',
      'ldap-service-account',
    );
    this.expectedBindDn = configService
      .getOrThrow<string>('LDAP_MANAGEMENT_BIND_DN')
      .trim();

    if (!this.expectedBindDn || /^cn=admin(?:,|$)/i.test(this.expectedBindDn)) {
      throw new Error(
        'LDAP_MANAGEMENT_BIND_DN must identify a restricted service account, not cn=admin',
      );
    }

    this.rotationEnabled =
      configService.get<string>('LDAP_MANAGEMENT_ROTATION_ENABLED', 'false') ===
      'true';
    this.rotateOnStartup =
      configService.get<string>(
        'LDAP_MANAGEMENT_ROTATE_ON_STARTUP',
        'false',
      ) === 'true';
    const intervalSeconds = Number(
      configService.get<string>(
        'LDAP_MANAGEMENT_ROTATION_INTERVAL_SECONDS',
        '86400',
      ),
    );

    if (!Number.isSafeInteger(intervalSeconds) || intervalSeconds < 3600) {
      throw new Error(
        'LDAP_MANAGEMENT_ROTATION_INTERVAL_SECONDS must be an integer of at least 3600',
      );
    }

    this.rotationIntervalMilliseconds = intervalSeconds * 1000;
  }

  onModuleInit(): void {
    if (!this.rotationEnabled) {
      this.logger.warn(
        'Automatic LDAP management password rotation is disabled',
      );
      return;
    }

    if (!this.vaultRotationService.isConfigured()) {
      throw new Error(
        'Automatic LDAP management password rotation requires the Vault rotation AppRole',
      );
    }

    this.rotationTimer = setInterval(() => {
      void this.rotateCredential().catch((error: unknown) => {
        this.logger.error(
          `Scheduled LDAP management credential rotation failed: ${this.errorMessage(error)}`,
        );
      });
    }, this.rotationIntervalMilliseconds);
    this.rotationTimer.unref();

    if (this.rotateOnStartup) {
      this.startupRotationTimer = setTimeout(() => {
        void this.rotateCredential().catch((error: unknown) => {
          this.logger.error(
            `Initial LDAP management credential rotation failed: ${this.errorMessage(error)}`,
          );
        });
      }, 5_000);
      this.startupRotationTimer.unref();
    }
  }

  onModuleDestroy(): void {
    if (this.rotationTimer) {
      clearInterval(this.rotationTimer);
      this.rotationTimer = undefined;
    }

    if (this.startupRotationTimer) {
      clearTimeout(this.startupRotationTimer);
      this.startupRotationTimer = undefined;
    }
  }

  async withClient<T>(operation: (client: Client) => Promise<T>): Promise<T> {
    return this.runExclusive(async () => {
      const secret = await this.vaultService.readSecret<CredentialSecret>(
        this.path,
        this.mount,
      );

      try {
        this.validateCredential(secret);
        const client = this.ldapService.createClient();

        try {
          await client.bind(secret.username, secret.password);
          return await operation(client);
        } finally {
          await client.unbind().catch(() => undefined);
        }
      } finally {
        scrubCredentialSecret(secret);
      }
    });
  }

  async rotateCredential(): Promise<void> {
    return this.runExclusive(async () => {
      const versioned = await this.vaultRotationService.readCredential(
        this.mount,
        this.path,
      );
      this.validateCredential(versioned.secret);

      const current = SensitiveCredential.consume(versioned.secret);
      let generatedPassword = `${randomBytes(32).toString('base64url')}aA1!`;
      const replacement = SensitiveCredential.consume({
        username: this.expectedBindDn,
        password: generatedPassword,
      });
      generatedPassword = '';
      let ldapChanged = false;

      try {
        await this.changePassword(current, replacement);
        ldapChanged = true;
        await replacement.withPlaintext(async (username, password) => {
          const secret = { username, password };

          try {
            await this.vaultRotationService.writeCredential(
              this.mount,
              this.path,
              secret,
              versioned.version,
            );
          } finally {
            scrubCredentialSecret(secret);
          }
        });
        this.logger.log('LDAP management service-account password rotated');
      } catch {
        if (ldapChanged) {
          try {
            await this.changePassword(replacement, current);
          } catch {
            this.logger.error(
              'LDAP management credential is out of sync with Vault; local Ubuntu recovery is required',
            );
            throw new ServiceUnavailableException(
              'LDAP management credential rotation requires manual recovery',
            );
          }
        }

        this.logger.error('LDAP management service-account rotation failed');
        throw new ServiceUnavailableException(
          'LDAP management credential rotation failed; previous password was restored',
        );
      } finally {
        current.dispose();
        replacement.dispose();
      }
    });
  }

  private async changePassword(
    authenticatingCredential: SensitiveCredential,
    replacementCredential: SensitiveCredential,
  ): Promise<void> {
    await authenticatingCredential.withPlaintext(async (username, password) => {
      await replacementCredential.withPlaintext(
        async (replacementUsername, replacementPassword) => {
          if (
            this.normalizeDn(username) !== this.normalizeDn(replacementUsername)
          ) {
            throw new Error(
              'LDAP rotation attempted to change another identity',
            );
          }

          const client = this.ldapService.createClient();

          try {
            await client.bind(username, password);
            await this.passwordModify(client, replacementPassword);
          } finally {
            await client.unbind().catch(() => undefined);
          }
        },
      );
    });
  }

  private async passwordModify(
    client: Client,
    newPassword: string,
  ): Promise<void> {
    const password = Buffer.from(newPassword, 'utf8');
    const passwordField = Buffer.concat([
      Buffer.from([0x82]),
      this.encodeLength(password.length),
      password,
    ]);
    const request = Buffer.concat([
      Buffer.from([0x30]),
      this.encodeLength(passwordField.length),
      passwordField,
    ]);

    try {
      await client.exop(PASSWORD_MODIFY_OID, request);
    } finally {
      password.fill(0);
      passwordField.fill(0);
      request.fill(0);
    }
  }

  private encodeLength(length: number): Buffer {
    if (length < 0x80) {
      return Buffer.from([length]);
    }

    const bytes: number[] = [];
    let remaining = length;

    while (remaining > 0) {
      bytes.unshift(remaining & 0xff);
      remaining >>>= 8;
    }

    return Buffer.from([0x80 | bytes.length, ...bytes]);
  }

  private validateCredential(secret: CredentialSecret): void {
    if (
      typeof secret?.username !== 'string' ||
      this.normalizeDn(secret.username) !==
        this.normalizeDn(this.expectedBindDn) ||
      typeof secret.password !== 'string' ||
      secret.password.length === 0
    ) {
      scrubCredentialSecret(secret);
      throw new ServiceUnavailableException(
        'Vault did not return the restricted LDAP management service account',
      );
    }
  }

  private normalizeDn(value: string): string {
    return value
      .trim()
      .replace(/\s*,\s*/g, ',')
      .toLowerCase();
  }

  private errorMessage(error: unknown): string {
    return error instanceof Error ? error.message : 'unknown error';
  }

  private async runExclusive<T>(operation: () => Promise<T>): Promise<T> {
    let release!: () => void;
    const predecessor = this.operationQueue;
    this.operationQueue = new Promise<void>((resolve) => {
      release = resolve;
    });
    await predecessor;

    try {
      return await operation();
    } finally {
      release();
    }
  }
}
