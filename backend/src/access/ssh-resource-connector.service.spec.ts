import { ConfigService } from '@nestjs/config';

import { Resource } from '../resources/resource.entity';
import { SensitiveCredential } from './sensitive-credential';
import {
  canonicalizeSshHostKeyFingerprint,
  SshResourceConnectorService,
} from './ssh-resource-connector.service';

describe('SshResourceConnectorService', () => {
  const resource = {
    code: 'linux-server',
    connectorType: 'ssh_broker',
    targetUrl: 'ssh://192.168.56.11:22/',
  } as Resource;
  const withPlaintext = jest.fn();
  const credentials = { withPlaintext } as unknown as SensitiveCredential;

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
    expect(withPlaintext).not.toHaveBeenCalled();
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
    expect(withPlaintext).not.toHaveBeenCalled();
  });
});
