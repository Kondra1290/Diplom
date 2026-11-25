import { EventEmitter } from 'node:events';

import { ConfigService } from '@nestjs/config';
import { Client } from 'ssh2';

import { Resource } from '../resources/resource.entity';
import { SensitiveCredential } from './sensitive-credential';
import {
  canonicalizeSshHostKeyFingerprint,
  SshResourceConnectorService,
} from './ssh-resource-connector.service';

jest.mock('ssh2', () => ({ Client: jest.fn() }));

describe('SshResourceConnectorService', () => {
  const resource = {
    code: 'linux-server',
    connectorType: 'ssh_broker',
    targetUrl: 'ssh://192.168.56.11:22/',
  } as Resource;
  const withSshAuthentication = jest.fn();
  const credentials = {
    withSshAuthentication,
  } as unknown as SensitiveCredential;

  beforeEach(() => jest.clearAllMocks());

  it('treats optional OpenSSH base64 padding as equivalent', () => {
    expect(canonicalizeSshHostKeyFingerprint('SHA256:Lx3aW1Vxmb4=')).toBe(
      canonicalizeSshHostKeyFingerprint('Lx3aW1Vxmb4'),
    );
  });

  it('rejects an SSH target outside ACCESS_TARGET_ALLOWLIST', async () => {
    const service = new SshResourceConnectorService({
      get: jest.fn((name: string) =>
        name === 'SSH_HOST_KEY_ALLOWLIST'
          ? '192.168.56.11:22=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
          : '',
      ),
    } as unknown as ConfigService);

    await expect(
      service.createSession(resource, 'petrov', [], credentials),
    ).rejects.toThrow('SSH target is absent from ACCESS_TARGET_ALLOWLIST');
    expect(withSshAuthentication).not.toHaveBeenCalled();
  });

  it('requires a pinned SSH host key before reading credentials', async () => {
    const service = new SshResourceConnectorService({
      get: jest.fn((name: string) =>
        name === 'ACCESS_TARGET_ALLOWLIST' ? '192.168.56.11:22' : '',
      ),
    } as unknown as ConfigService);

    await expect(
      service.createSession(resource, 'petrov', [], credentials),
    ).rejects.toThrow(
      'SSH host key fingerprint is not configured for 192.168.56.11:22',
    );
    expect(withSshAuthentication).not.toHaveBeenCalled();
  });

  it('keeps SSH errors handled while a failed handshake is torn down', async () => {
    const client = new EventEmitter() as EventEmitter & {
      connect: jest.Mock;
      destroy: jest.Mock;
    };
    client.connect = jest.fn(() => {
      queueMicrotask(() =>
        client.emit('error', new Error('handshake timeout')),
      );
    });
    client.destroy = jest.fn();
    jest.mocked(Client).mockImplementation(() => client as never);
    const failingCredentials = {
      withSshAuthentication: <T>(
        operation: (authentication: {
          username: string;
          password: string;
        }) => Promise<T>,
      ): Promise<T> =>
        operation({ username: 'ssh-user', password: 'ssh-password' }),
    } as SensitiveCredential;
    const service = new SshResourceConnectorService({
      get: jest.fn((name: string) => {
        if (name === 'ACCESS_TARGET_ALLOWLIST') return '192.168.56.11:22';
        if (name === 'SSH_HOST_KEY_ALLOWLIST') {
          return '192.168.56.11:22=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
        }
        return '';
      }),
    } as unknown as ConfigService);

    await expect(
      service.createSession(resource, 'petrov', [], failingCredentials),
    ).rejects.toThrow('SSH authentication failed: handshake timeout');

    expect(client.destroy).toHaveBeenCalledTimes(1);
    expect(client.listenerCount('error')).toBeGreaterThan(0);
    expect(() =>
      client.emit('error', new Error('late socket error')),
    ).not.toThrow();
  });

  it('passes a private key from Vault to ssh2 without a password', async () => {
    const client = new EventEmitter() as EventEmitter & {
      connect: jest.Mock;
      destroy: jest.Mock;
    };
    client.connect = jest.fn(() => queueMicrotask(() => client.emit('ready')));
    client.destroy = jest.fn();
    jest.mocked(Client).mockImplementation(() => client as never);
    const privateKey = Buffer.from('private-key-data');
    const keyCredentials = {
      withSshAuthentication: <T>(
        operation: (authentication: {
          username: string;
          privateKey: Buffer;
        }) => Promise<T>,
      ): Promise<T> => operation({ username: 'petrov', privateKey }),
    } as SensitiveCredential;
    const service = new SshResourceConnectorService({
      get: jest.fn((name: string) => {
        if (name === 'ACCESS_TARGET_ALLOWLIST') return '192.168.56.11:22';
        if (name === 'SSH_HOST_KEY_ALLOWLIST') {
          return '192.168.56.11:22=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
        }
        return '';
      }),
    } as unknown as ConfigService);

    await expect(
      service.createSession(resource, 'petrov', [], keyCredentials),
    ).resolves.toMatchObject({ username: 'petrov' });

    expect(client.connect).toHaveBeenCalledWith(
      expect.objectContaining({
        username: 'petrov',
        privateKey,
      }),
    );
  });
});
