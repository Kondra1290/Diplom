import { UnauthorizedException } from '@nestjs/common';
import { TLSSocket } from 'node:tls';

import {
  ClientCertificateGuard,
  extractClientCertificateIdentity,
} from './client-certificate.guard';
import {
  isConfiguredHardwareAdminCertificate,
  isHardwareAdminCertificateAllowed,
} from './hardware-admin-certificate-policy';

describe('extractClientCertificateIdentity', () => {
  it('uses the constrained PAM URI SAN for a Vault-issued hardware certificate', () => {
    expect(
      extractClientCertificateIdentity({
        subject: { CN: 'ivanov.pam-token.corp.test' },
        subjectaltname: 'URI:urn:pam:user:ivanov',
      }),
    ).toBe('ivanov');
  });

  it('rejects a certificate that identifies the user only through CN', () => {
    expect(
      extractClientCertificateIdentity({ subject: { CN: 'petrov' } }),
    ).toBeUndefined();
  });

  it('rejects ambiguous PAM URI SAN identities', () => {
    expect(
      extractClientCertificateIdentity({
        subjectaltname:
          'URI:urn:pam:user:petrov, URI:urn:pam:user:ivanov',
      }),
    ).toBeUndefined();
  });
});

describe('isHardwareAdminCertificateAllowed', () => {
  const enabledPolicy = {
    ADMIN_HARDWARE_CERTIFICATE_REQUIRED: 'true',
    ADMIN_HARDWARE_USERNAME: 'admin1',
    ADMIN_HARDWARE_CERTIFICATE_SERIALS: 'AA:01, bb02',
  };

  it('does not affect users other than the protected administrator', () => {
    expect(
      isHardwareAdminCertificateAllowed('petrov', 'FF01', enabledPolicy),
    ).toBe(true);
  });

  it('accepts an allowlisted administrator certificate serial', () => {
    expect(
      isHardwareAdminCertificateAllowed('admin1', 'aa01', enabledPolicy),
    ).toBe(true);
    expect(
      isHardwareAdminCertificateAllowed('admin1', 'BB:02', enabledPolicy),
    ).toBe(true);
    expect(
      isConfiguredHardwareAdminCertificate('admin1', 'BB:02', enabledPolicy),
    ).toBe(true);
  });

  it('rejects a different certificate with the same administrator CN', () => {
    expect(
      isHardwareAdminCertificateAllowed('admin1', 'CC03', enabledPolicy),
    ).toBe(false);
    expect(
      isConfiguredHardwareAdminCertificate('admin1', 'CC03', enabledPolicy),
    ).toBe(false);
  });

  it('fails closed when the hardware policy is enabled without a serial', () => {
    expect(
      isHardwareAdminCertificateAllowed('admin1', 'AA01', {
        ADMIN_HARDWARE_CERTIFICATE_REQUIRED: 'true',
        ADMIN_HARDWARE_USERNAME: 'admin1',
        ADMIN_HARDWARE_CERTIFICATE_SERIALS: '',
      }),
    ).toBe(false);
  });

  it('preserves the existing behavior while the policy is not activated', () => {
    expect(
      isHardwareAdminCertificateAllowed('admin1', 'CC03', {
        ADMIN_HARDWARE_CERTIFICATE_REQUIRED: 'false',
      }),
    ).toBe(true);
  });
});

describe('ClientCertificateGuard certificate classification', () => {
  function createContext(
    certificate: {
      subject: { CN: string };
      subjectaltname?: string;
      serialNumber: string;
      fingerprint256: string;
    } = {
      subject: { CN: 'ivanov' },
      subjectaltname: 'URI:urn:pam:user:ivanov',
      serialNumber: 'AA:01',
      fingerprint256: '11:22',
    },
  ) {
    const socket = Object.create(TLSSocket.prototype) as TLSSocket;
    Object.defineProperty(socket, 'authorized', { value: true });
    socket.getPeerCertificate = jest.fn().mockReturnValue(certificate);
    const request = { socket, ip: '127.0.0.1' } as Record<string, unknown>;
    const context = {
      switchToHttp: () => ({ getRequest: () => request }),
    };
    return { context, request };
  }

  it('uses hardware-token status without consulting demo revocation state', async () => {
    const demoRevocations = { isRevoked: jest.fn().mockResolvedValue(true) };
    const hardwareTokens = {
      isRegisteredCertificate: jest.fn().mockResolvedValue(true),
      validateAndActivateFirstUse: jest.fn().mockResolvedValue(true),
      hasBoundTokenForOwner: jest.fn().mockResolvedValue(true),
    };
    const guard = new ClientCertificateGuard(
      demoRevocations as never,
      hardwareTokens as never,
    );
    const { context, request } = createContext();

    await expect(guard.canActivate(context as never)).resolves.toBe(true);
    expect(hardwareTokens.validateAndActivateFirstUse).toHaveBeenCalledWith(
      'ivanov',
      'AA01',
      '1122',
      '127.0.0.1',
    );
    expect(demoRevocations.isRevoked).not.toHaveBeenCalled();
    expect(hardwareTokens.hasBoundTokenForOwner).not.toHaveBeenCalled();
    expect(request.clientCertificateKind).toBe('REGISTERED_HARDWARE_TOKEN');
  });

  it('uses a trusted-device session on the certificate-independent browser portal', async () => {
    const request = {
      socket: {},
      ip: '127.0.0.1',
      path: '/ldap/me',
      headers: { cookie: `pam_device_session=${'S'.repeat(43)}` },
    } as Record<string, unknown>;
    const context = {
      switchToHttp: () => ({ getRequest: () => request }),
    };
    const trustedDevices = {
      authenticateSession: jest.fn().mockResolvedValue({
        username: 'admin1',
        userCertificateSerial: 'AA01',
        deviceId: 'device-id',
        deviceName: 'WORKSTATION-1',
      }),
    };
    const hardwareTokens = {
      isRegisteredCertificate: jest.fn().mockResolvedValue(true),
    };
    const allowedCertificates = {
      listAllowedSerials: jest.fn().mockResolvedValue(['AA01']),
    };
    const guard = new ClientCertificateGuard(
      { isRevoked: jest.fn() } as never,
      hardwareTokens as never,
      undefined,
      trustedDevices as never,
      allowedCertificates as never,
    );

    await expect(guard.canActivate(context as never)).resolves.toBe(true);
    expect(request).toMatchObject({
      clientIdentity: 'admin1',
      clientCertificateSerialNumber: 'AA01',
      clientCertificateKind: 'REGISTERED_HARDWARE_TOKEN',
      trustedDeviceId: 'device-id',
    });
  });

  it('rejects an existing browser session after its certificate is revoked', async () => {
    const request = {
      socket: {},
      ip: '127.0.0.1',
      path: '/ldap/me',
      headers: { cookie: `pam_device_session=${'S'.repeat(43)}` },
    } as Record<string, unknown>;
    const context = {
      switchToHttp: () => ({ getRequest: () => request }),
    };
    const guard = new ClientCertificateGuard(
      { isRevoked: jest.fn() } as never,
      { isRegisteredCertificate: jest.fn() } as never,
      undefined,
      {
        authenticateSession: jest.fn().mockResolvedValue({
          username: 'admin1',
          userCertificateSerial: 'AA01',
          deviceId: 'device-id',
          deviceName: 'WORKSTATION-1',
        }),
      } as never,
      { listAllowedSerials: jest.fn().mockResolvedValue([]) } as never,
    );

    await expect(guard.canActivate(context as never)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('checks local revocation only for an unregistered demo certificate', async () => {
    const demoRevocations = { isRevoked: jest.fn().mockResolvedValue(true) };
    const hardwareTokens = {
      isRegisteredCertificate: jest.fn().mockResolvedValue(false),
      validateAndActivateFirstUse: jest.fn().mockResolvedValue(false),
      hasBoundTokenForOwner: jest.fn().mockResolvedValue(false),
    };
    const guard = new ClientCertificateGuard(
      demoRevocations as never,
      hardwareTokens as never,
    );
    const { context } = createContext();

    await expect(guard.canActivate(context as never)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(demoRevocations.isRevoked).toHaveBeenCalledWith('AA01');
  });

  it('records a failed login when the presented certificate is rejected', async () => {
    const demoRevocations = { isRevoked: jest.fn().mockResolvedValue(true) };
    const hardwareTokens = {
      isRegisteredCertificate: jest.fn().mockResolvedValue(false),
      validateAndActivateFirstUse: jest.fn().mockResolvedValue(false),
      hasBoundTokenForOwner: jest.fn().mockResolvedValue(false),
    };
    const auditService = { record: jest.fn().mockResolvedValue(undefined) };
    const guard = new ClientCertificateGuard(
      demoRevocations as never,
      hardwareTokens as never,
      auditService as never,
    );
    const { context, request } = createContext();
    request.path = '/ldap/me';

    await expect(guard.canActivate(context as never)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'USER_LOGIN_FAILED',
        actorUsername: 'ivanov',
        resultCode: 'DENY',
      }),
    );
  });

  it('marks an allowed unregistered certificate as software demo', async () => {
    const demoRevocations = { isRevoked: jest.fn().mockResolvedValue(false) };
    const hardwareTokens = {
      isRegisteredCertificate: jest.fn().mockResolvedValue(false),
      validateAndActivateFirstUse: jest.fn().mockResolvedValue(false),
      hasBoundTokenForOwner: jest.fn().mockResolvedValue(false),
    };
    const guard = new ClientCertificateGuard(
      demoRevocations as never,
      hardwareTokens as never,
    );
    const { context, request } = createContext();

    await expect(guard.canActivate(context as never)).resolves.toBe(true);
    expect(request.clientCertificateKind).toBe('SOFTWARE_DEMO');
  });

  it('rejects a superseded software certificate for a regular user', async () => {
    const demoRevocations = { isRevoked: jest.fn().mockResolvedValue(false) };
    const hardwareTokens = {
      isRegisteredCertificate: jest.fn().mockResolvedValue(false),
      validateAndActivateFirstUse: jest.fn().mockResolvedValue(false),
      hasBoundTokenForOwner: jest.fn().mockResolvedValue(false),
    };
    const allowedCertificates = {
      listAllowedSerials: jest.fn().mockResolvedValue(['NEW01']),
    };
    const guard = new ClientCertificateGuard(
      demoRevocations as never,
      hardwareTokens as never,
      undefined,
      undefined,
      allowedCertificates as never,
    );
    const { context } = createContext({
      subject: { CN: 'ivanov' },
      subjectaltname: 'URI:urn:pam:user:ivanov',
      serialNumber: 'OLD01',
      fingerprint256: '11:22',
    });

    await expect(guard.canActivate(context as never)).rejects.toThrow(
      'Предъявленный программный сертификат не является текущим сертификатом пользователя',
    );
    expect(demoRevocations.isRevoked).not.toHaveBeenCalled();
  });

  it('rejects a demo certificate when its owner has a bound hardware token', async () => {
    const demoRevocations = { isRevoked: jest.fn().mockResolvedValue(false) };
    const hardwareTokens = {
      isRegisteredCertificate: jest.fn().mockResolvedValue(false),
      validateAndActivateFirstUse: jest.fn(),
      hasBoundTokenForOwner: jest.fn().mockResolvedValue(true),
    };
    const guard = new ClientCertificateGuard(
      demoRevocations as never,
      hardwareTokens as never,
    );
    const { context, request } = createContext();

    await expect(guard.canActivate(context as never)).rejects.toThrow(
      'Предъявленный сертификат пользователя не зарегистрирован как действующий аппаратный токен',
    );
    expect(hardwareTokens.validateAndActivateFirstUse).not.toHaveBeenCalled();
    expect(demoRevocations.isRevoked).not.toHaveBeenCalled();
    expect(hardwareTokens.hasBoundTokenForOwner).toHaveBeenCalledWith('ivanov');
    expect(request.clientCertificateKind).toBeUndefined();
  });

  it('accepts a hidden testing certificate alongside a bound hardware token', async () => {
    const demoRevocations = { isRevoked: jest.fn().mockResolvedValue(true) };
    const hardwareTokens = {
      isRegisteredCertificate: jest.fn().mockResolvedValue(false),
      validateAndActivateFirstUse: jest.fn(),
      hasBoundTokenForOwner: jest.fn().mockResolvedValue(true),
    };
    const testingCertificates = {
      isAllowed: jest.fn().mockReturnValue(true),
    };
    const guard = new ClientCertificateGuard(
      demoRevocations as never,
      hardwareTokens as never,
      undefined,
      undefined,
      undefined,
      testingCertificates as never,
    );
    const { context, request } = createContext({
      subject: { CN: 'admin1' },
      subjectaltname: 'URI:urn:pam:user:admin1',
      serialNumber: 'TEST01',
      fingerprint256: '11:22',
    });

    await expect(guard.canActivate(context as never)).resolves.toBe(true);
    expect(request.clientCertificateKind).toBe('TESTING_EXPORTABLE');
    expect(hardwareTokens.hasBoundTokenForOwner).not.toHaveBeenCalled();
    expect(demoRevocations.isRevoked).not.toHaveBeenCalled();
  });

  it('accepts an allowlisted administrator token before the stale-software check', async () => {
    const previous = {
      required: process.env.ADMIN_HARDWARE_CERTIFICATE_REQUIRED,
      username: process.env.ADMIN_HARDWARE_USERNAME,
      serials: process.env.ADMIN_HARDWARE_CERTIFICATE_SERIALS,
    };
    process.env.ADMIN_HARDWARE_CERTIFICATE_REQUIRED = 'true';
    process.env.ADMIN_HARDWARE_USERNAME = 'admin1';
    process.env.ADMIN_HARDWARE_CERTIFICATE_SERIALS = 'AA01';

    try {
      const demoRevocations = { isRevoked: jest.fn().mockResolvedValue(false) };
      const hardwareTokens = {
        isRegisteredCertificate: jest.fn().mockResolvedValue(false),
        validateAndActivateFirstUse: jest.fn(),
        hasBoundTokenForOwner: jest.fn().mockResolvedValue(true),
      };
      const guard = new ClientCertificateGuard(
        demoRevocations as never,
        hardwareTokens as never,
      );
      const { context, request } = createContext({
        subject: { CN: 'admin1.pam-token.corp.test' },
        subjectaltname: 'URI:urn:pam:user:admin1',
        serialNumber: 'AA:01',
      });

      await expect(guard.canActivate(context as never)).resolves.toBe(true);
      expect(hardwareTokens.hasBoundTokenForOwner).not.toHaveBeenCalled();
      expect(demoRevocations.isRevoked).not.toHaveBeenCalled();
      expect(request.clientCertificateKind).toBe('CONFIGURED_ADMIN_TOKEN');
    } finally {
      restoreEnvironment(
        'ADMIN_HARDWARE_CERTIFICATE_REQUIRED',
        previous.required,
      );
      restoreEnvironment('ADMIN_HARDWARE_USERNAME', previous.username);
      restoreEnvironment(
        'ADMIN_HARDWARE_CERTIFICATE_SERIALS',
        previous.serials,
      );
    }
  });

  it('accepts the selected software certificate for an administrator without a bound token', async () => {
    const previous = {
      required: process.env.ADMIN_HARDWARE_CERTIFICATE_REQUIRED,
      username: process.env.ADMIN_HARDWARE_USERNAME,
      serials: process.env.ADMIN_HARDWARE_CERTIFICATE_SERIALS,
    };
    process.env.ADMIN_HARDWARE_CERTIFICATE_REQUIRED = 'true';
    process.env.ADMIN_HARDWARE_USERNAME = 'admin1';
    process.env.ADMIN_HARDWARE_CERTIFICATE_SERIALS = 'OLD01';

    try {
      const demoRevocations = { isRevoked: jest.fn().mockResolvedValue(false) };
      const hardwareTokens = {
        isRegisteredCertificate: jest.fn().mockResolvedValue(false),
        hasBoundTokenForOwner: jest.fn().mockResolvedValue(false),
      };
      const allowedCertificates = {
        listAllowedSerials: jest.fn().mockResolvedValue(['AA01']),
      };
      const guard = new ClientCertificateGuard(
        demoRevocations as never,
        hardwareTokens as never,
        undefined,
        undefined,
        allowedCertificates as never,
      );
      const { context, request } = createContext({
        subject: { CN: 'admin1' },
        subjectaltname: 'URI:urn:pam:user:admin1',
        serialNumber: 'AA:01',
        fingerprint256: '11:22',
      });

      await expect(guard.canActivate(context as never)).resolves.toBe(true);
      expect(request.clientCertificateKind).toBe('SOFTWARE_DEMO');
      expect(allowedCertificates.listAllowedSerials).toHaveBeenCalled();
    } finally {
      restoreEnvironment(
        'ADMIN_HARDWARE_CERTIFICATE_REQUIRED',
        previous.required,
      );
      restoreEnvironment('ADMIN_HARDWARE_USERNAME', previous.username);
      restoreEnvironment(
        'ADMIN_HARDWARE_CERTIFICATE_SERIALS',
        previous.serials,
      );
    }
  });
});

function restoreEnvironment(name: string, value: string | undefined): void {
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}
