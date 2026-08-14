import { ConfigService } from '@nestjs/config';

import { VaultRotationService } from '../integrations/vault-rotation.service';
import { VaultService } from '../integrations/vault.service';
import { LdapService } from '../ldap/ldap.service';
import { LdapManagementCredentialService } from './ldap-management-credential.service';

describe('LdapManagementCredentialService', () => {
  const expectedDn = 'uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test';
  const settings: Record<string, string> = {
    LDAP_MANAGEMENT_BIND_DN: expectedDn,
    LDAP_MANAGEMENT_VAULT_MOUNT: 'secret',
    LDAP_MANAGEMENT_VAULT_PATH: 'ldap-service-account',
    LDAP_MANAGEMENT_ROTATION_ENABLED: 'false',
    LDAP_MANAGEMENT_ROTATE_ON_STARTUP: 'false',
    LDAP_MANAGEMENT_ROTATION_INTERVAL_SECONDS: '86400',
  };
  const client = {
    bind: jest.fn(),
    unbind: jest.fn(),
    exop: jest.fn(),
  };
  const ldapService = {
    createClient: jest.fn(() => client),
  };
  const vaultService = {
    readSecret: jest.fn(),
  };
  const vaultRotationService = {
    isConfigured: jest.fn(() => true),
    readCredential: jest.fn(),
    writeCredential: jest.fn(),
  };

  function createService(overrides: Record<string, string> = {}) {
    const configuration = { ...settings, ...overrides };
    const configService = {
      get: jest.fn((name: string, fallback?: string) =>
        configuration[name] === undefined ? fallback : configuration[name],
      ),
      getOrThrow: jest.fn((name: string) => {
        const value = configuration[name];
        if (value === undefined) throw new Error(`Missing ${name}`);
        return value;
      }),
    };

    return new LdapManagementCredentialService(
      configService as unknown as ConfigService,
      ldapService as unknown as LdapService,
      vaultService as unknown as VaultService,
      vaultRotationService as unknown as VaultRotationService,
    );
  }

  beforeEach(() => {
    jest.clearAllMocks();
    client.bind.mockResolvedValue(undefined);
    client.unbind.mockResolvedValue(undefined);
    client.exop.mockResolvedValue({});
    vaultRotationService.isConfigured.mockReturnValue(true);
    vaultRotationService.writeCredential.mockResolvedValue(2);
  });

  it('refuses to use cn=admin as the application management identity', () => {
    expect(() =>
      createService({
        LDAP_MANAGEMENT_BIND_DN: 'cn=admin,dc=corp,dc=test',
      }),
    ).toThrow(/not cn=admin/);
  });

  it('binds only as the configured restricted service account', async () => {
    const secret = { username: expectedDn, password: 'temporary-password' };
    vaultService.readSecret.mockResolvedValue(secret);
    const service = createService();
    const operation = jest.fn().mockResolvedValue('ok');

    await expect(service.withClient(operation)).resolves.toBe('ok');
    expect(client.bind).toHaveBeenCalledWith(expectedDn, 'temporary-password');
    expect(operation).toHaveBeenCalledWith(client);
    expect(client.unbind).toHaveBeenCalled();
    expect(secret).toEqual({});
  });

  it('rotates its own LDAP password and commits the next Vault version', async () => {
    const currentSecret = { username: expectedDn, password: 'old-password' };
    vaultRotationService.readCredential.mockResolvedValue({
      secret: currentSecret,
      version: 7,
    });
    let passwordModifyRequest: Buffer | undefined;
    let writtenCredential: { username: string; password: string } | undefined;
    client.exop.mockImplementation((_oid: string, value: Buffer) => {
      passwordModifyRequest = Buffer.from(value);
      return Promise.resolve({});
    });
    vaultRotationService.writeCredential.mockImplementation(
      (_mount: string, _path: string, secret: typeof writtenCredential) => {
        writtenCredential = secret ? { ...secret } : undefined;
        return Promise.resolve(8);
      },
    );
    const service = createService();

    await expect(service.rotateCredential()).resolves.toBeUndefined();
    expect(client.bind).toHaveBeenCalledWith(expectedDn, 'old-password');
    expect(client.exop).toHaveBeenCalledWith(
      '1.3.6.1.4.1.4203.1.11.1',
      expect.any(Buffer),
    );
    expect(passwordModifyRequest?.[0]).toBe(0x30);
    expect(vaultRotationService.writeCredential).toHaveBeenCalledWith(
      'secret',
      'ldap-service-account',
      expect.any(Object),
      7,
    );
    expect(writtenCredential?.username).toBe(expectedDn);
    expect(writtenCredential?.password).not.toBe('old-password');
    expect(currentSecret).toEqual({});
  });

  it('restores the previous LDAP password when the Vault CAS update fails', async () => {
    vaultRotationService.readCredential.mockResolvedValue({
      secret: { username: expectedDn, password: 'old-password' },
      version: 4,
    });
    vaultRotationService.writeCredential.mockRejectedValue(
      new Error('Vault unavailable'),
    );
    const service = createService();

    await expect(service.rotateCredential()).rejects.toThrow(
      /previous password was restored/,
    );
    expect(client.bind).toHaveBeenCalledTimes(2);
    expect(client.bind).toHaveBeenNthCalledWith(1, expectedDn, 'old-password');
    const secondBind = client.bind.mock.calls[1] as unknown as [string, string];
    expect(secondBind[0]).toBe(expectedDn);
    expect(secondBind[1]).not.toBe('old-password');
    expect(client.exop).toHaveBeenCalledTimes(2);
  });
});
