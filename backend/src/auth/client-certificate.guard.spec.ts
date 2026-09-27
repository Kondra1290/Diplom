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
        subject: { CN: 'pam-hardware-client.corp.test' },
        subjectaltname: 'URI:urn:pam:user:ivanov',
      }),
    ).toBe('ivanov');
  });

  it('keeps CN compatibility for existing demonstration certificates', () => {
    expect(
      extractClientCertificateIdentity({ subject: { CN: 'petrov' } }),
    ).toBe('petrov');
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
  function createContext() {
    const socket = Object.create(TLSSocket.prototype) as TLSSocket;
    Object.defineProperty(socket, 'authorized', { value: true });
    socket.getPeerCertificate = jest.fn().mockReturnValue({
      subject: { CN: 'ivanov' },
      serialNumber: 'AA:01',
    });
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
    expect(demoRevocations.isRevoked).not.toHaveBeenCalled();
    expect(hardwareTokens.hasBoundTokenForOwner).not.toHaveBeenCalled();
    expect(request.clientCertificateKind).toBe('REGISTERED_HARDWARE_TOKEN');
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
    const { context } = createContext();

    await expect(guard.canActivate(context as never)).rejects.toThrow(
      'Для пользователя зарегистрирован аппаратный токен',
    );
    expect(hardwareTokens.validateAndActivateFirstUse).not.toHaveBeenCalled();
    expect(demoRevocations.isRevoked).not.toHaveBeenCalled();
  });
});
