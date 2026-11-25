import { createHash } from 'node:crypto';

import {
  ConflictException,
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Client, type ClientChannel } from 'ssh2';

import { Resource } from '../resources/resource.entity';
import { SensitiveCredential } from './sensitive-credential';
import type { SshSessionState } from './target-session-state';

interface SshTarget {
  hostname: string;
  port: number;
  authority: string;
}

export function canonicalizeSshHostKeyFingerprint(value: string): string {
  return value.replace(/^SHA256:/, '').replace(/=+$/, '');
}

@Injectable()
export class SshResourceConnectorService {
  private readonly logger = new Logger(SshResourceConnectorService.name);

  constructor(private readonly configService: ConfigService) {}

  async createSession(
    resource: Resource,
    _identityUsername: string,
    _identityGroups: string[],
    credentials: SensitiveCredential,
  ): Promise<SshSessionState> {
    if (resource.connectorType !== 'ssh_broker' || !resource.targetUrl) {
      throw new ServiceUnavailableException(
        'SSH resource connector is not configured',
      );
    }

    const target = this.parseTarget(resource.targetUrl);
    const expectedFingerprint = this.expectedHostFingerprint(target.authority);

    return credentials.withSshAuthentication(async (authentication) => {
      if (
        !authentication.username ||
        (!authentication.password && !authentication.privateKey)
      ) {
        throw new ServiceUnavailableException(
          'SSH credentials are missing from Vault',
        );
      }

      const client = new Client();
      // ssh2 may emit another error while a failed handshake is being torn
      // down. Keep a permanent listener from the moment the client is created
      // so a target outage can never become an uncaught process-level error.
      client.on('error', (error) => {
        this.logger.warn(
          `SSH connection ${target.authority} failed: ${error.message}`,
        );
      });

      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const finish = (error?: Error) => {
          if (settled) return;
          settled = true;
          client.removeListener('ready', onReady);
          client.removeListener('error', onError);
          client.removeListener('close', onClose);
          if (error) reject(error);
          else resolve();
        };
        const onReady = () => finish();
        const onError = (error: Error) => finish(error);
        const onClose = () =>
          finish(new Error('SSH connection closed during authentication'));

        client.once('ready', onReady);
        client.once('error', onError);
        client.once('close', onClose);
        client.connect({
          host: target.hostname,
          port: target.port,
          username: authentication.username,
          ...(authentication.privateKey
            ? {
                privateKey: authentication.privateKey,
                ...(authentication.passphrase
                  ? { passphrase: authentication.passphrase }
                  : {}),
              }
            : { password: authentication.password }),
          readyTimeout: 10_000,
          keepaliveInterval: 15_000,
          keepaliveCountMax: 2,
          algorithms: {
            serverHostKey: ['ssh-ed25519'],
          },
          hostVerifier: (hostKey: Buffer) =>
            canonicalizeSshHostKeyFingerprint(
              createHash('sha256').update(hostKey).digest('base64'),
            ) === canonicalizeSshHostKeyFingerprint(expectedFingerprint),
        });
      }).catch((error: unknown) => {
        client.destroy();
        throw new ServiceUnavailableException(
          `SSH authentication failed: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      });

      return {
        kind: 'ssh-client',
        client,
        username: authentication.username,
        serverHost: target.hostname,
        serverPort: target.port,
      };
    });
  }

  async openShell(
    state: SshSessionState,
    columns: number,
    rows: number,
  ): Promise<ClientChannel> {
    if (state.shell && !state.shell.destroyed) {
      throw new ConflictException('SSH terminal is already connected');
    }

    const shell = await new Promise<ClientChannel>((resolve, reject) => {
      state.client.shell(
        {
          term: 'xterm-256color',
          cols: this.normalizeDimension(columns, 20, 300, 120),
          rows: this.normalizeDimension(rows, 5, 120, 30),
        },
        (error, channel) => {
          if (error) reject(error);
          else resolve(channel);
        },
      );
    }).catch((error: unknown) => {
      throw new ServiceUnavailableException(
        `SSH shell could not be opened: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    });

    state.shell = shell;
    shell.once('close', () => {
      if (state.shell === shell) state.shell = undefined;
    });
    return shell;
  }

  resizeShell(state: SshSessionState, columns: number, rows: number): void {
    if (!state.shell || state.shell.destroyed) return;
    state.shell.setWindow(
      this.normalizeDimension(rows, 5, 120, 30),
      this.normalizeDimension(columns, 20, 300, 120),
      0,
      0,
    );
  }

  private parseTarget(targetUrl: string): SshTarget {
    let url: URL;

    try {
      url = new URL(targetUrl);
    } catch {
      throw new ServiceUnavailableException('SSH target URL is invalid');
    }

    const port = Number(url.port || 22);
    const hostname = url.hostname.toLowerCase();
    const authority = `${hostname}:${port}`;
    const allowedTargets = new Set(
      (this.configService.get<string>('ACCESS_TARGET_ALLOWLIST') ?? '')
        .split(',')
        .map((value) => value.trim().toLowerCase())
        .filter(Boolean),
    );
    const loopback = ['127.0.0.1', 'localhost', '::1'].includes(hostname);

    if (
      url.protocol !== 'ssh:' ||
      url.username ||
      url.password ||
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65_535 ||
      (!loopback && !allowedTargets.has(authority))
    ) {
      throw new ServiceUnavailableException(
        'SSH target is absent from ACCESS_TARGET_ALLOWLIST',
      );
    }

    return { hostname, port, authority };
  }

  private expectedHostFingerprint(authority: string): string {
    const entries = (
      this.configService.get<string>('SSH_HOST_KEY_ALLOWLIST') ?? ''
    )
      .split(',')
      .map((value) => value.trim())
      .filter(Boolean);

    for (const entry of entries) {
      const separator = entry.indexOf('=');
      if (separator < 1) continue;
      if (entry.slice(0, separator).trim().toLowerCase() !== authority) {
        continue;
      }
      const fingerprint = entry.slice(separator + 1).trim();
      if (/^SHA256:[A-Za-z0-9+/]+={0,2}$/.test(fingerprint)) {
        return fingerprint.slice('SHA256:'.length);
      }
    }

    throw new ServiceUnavailableException(
      `SSH host key fingerprint is not configured for ${authority}`,
    );
  }

  private normalizeDimension(
    value: number,
    minimum: number,
    maximum: number,
    fallback: number,
  ): number {
    return Number.isInteger(value)
      ? Math.min(maximum, Math.max(minimum, value))
      : fallback;
  }
}
