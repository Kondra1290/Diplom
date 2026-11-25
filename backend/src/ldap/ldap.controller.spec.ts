/* eslint-disable @typescript-eslint/unbound-method */
import { ForbiddenException, UnauthorizedException } from '@nestjs/common';
import type { Response } from 'express';

import type { AuthenticatedRequest } from '../auth/client-identity.decorator';
import { LdapController } from './ldap.controller';
import type { LdapService, LdapUserIdentity } from './ldap.service';

describe('LdapController administrator login', () => {
  const originalFrontendOrigins = process.env.FRONTEND_ORIGINS;

  afterEach(() => {
    if (originalFrontendOrigins === undefined) {
      delete process.env.FRONTEND_ORIGINS;
    } else {
      process.env.FRONTEND_ORIGINS = originalFrontendOrigins;
    }
  });

  it('does not record an identity lookup as a new system login', async () => {
    const identity: LdapUserIdentity = {
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees'],
      role: 'user',
      canManageSystem: false,
      canApproveAccess: false,
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue(identity),
    } as unknown as LdapService;
    const auditService = { record: jest.fn().mockResolvedValue(undefined) };
    const controller = new LdapController(ldapService, auditService as never);

    await expect(
      controller.getCurrentIdentity('petrov', '127.0.0.1'),
    ).resolves.toEqual(identity);
    expect(auditService.record).not.toHaveBeenCalled();
  });

  it('records a failed login when the certificate owner is absent from LDAP', async () => {
    const ldapService = {
      findIdentity: jest
        .fn()
        .mockRejectedValue(new UnauthorizedException('Пользователь не найден')),
    } as unknown as LdapService;
    const auditService = { record: jest.fn().mockResolvedValue(undefined) };
    const controller = new LdapController(ldapService, auditService as never);

    await expect(
      controller.getCurrentIdentity('unknown-user', '127.0.0.1'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'USER_LOGIN_FAILED',
        actorUsername: 'unknown-user',
        resultCode: 'DENY',
      }),
    );
  });

  it('redirects a validated system administrator to the admin console', async () => {
    process.env.FRONTEND_ORIGINS =
      'https://localhost:5173,https://127.0.0.1:5173';
    const identity: LdapUserIdentity = {
      username: 'admin2',
      displayName: 'Second Admin',
      groups: ['admins'],
      role: 'user',
      canManageSystem: true,
      canApproveAccess: false,
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue(identity),
    } as unknown as LdapService;
    const response = {
      redirect: jest.fn(),
    } as unknown as Response;
    const controller = new LdapController(ldapService);

    await controller.completeAdministratorLogin('admin2', response);

    expect(ldapService.findIdentity).toHaveBeenCalledWith('admin2');
    expect(response.redirect).toHaveBeenCalledWith(303, '/ldap/admin-console');
  });

  it('sets a Lax device session cookie for the loopback-agent redirect', async () => {
    const identity: LdapUserIdentity = {
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees'],
      role: 'user',
      canManageSystem: false,
      canApproveAccess: false,
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue(identity),
    } as unknown as LdapService;
    const expiresAt = new Date('2030-01-01T00:00:00Z');
    const trustedDevices = {
      consumeGrant: jest.fn().mockResolvedValue({
        token: 'S'.repeat(43),
        expiresAt,
        deviceId: '550e8400-e29b-41d4-a716-446655440000',
        deviceName: 'WORKSTATION-1',
      }),
    };
    const response = {
      clearCookie: jest.fn(),
      cookie: jest.fn(),
      setHeader: jest.fn(),
      redirect: jest.fn(),
    } as unknown as Response;
    const controller = new LdapController(
      ldapService,
      undefined,
      trustedDevices as never,
    );

    await controller.completeTrustedDeviceLogin(
      'petrov',
      '01:23',
      'G'.repeat(43),
      undefined,
      '::1',
      response,
    );

    expect(response.cookie).toHaveBeenCalledWith(
      'pam_device_session',
      'S'.repeat(43),
      expect.objectContaining({
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        path: '/',
        expires: expiresAt,
      }),
    );
    expect(response.redirect).toHaveBeenCalledWith(303, '/ldap/access-console');
  });

  it('records a successful login when the trusted-device session is created', async () => {
    const identity: LdapUserIdentity = {
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees'],
      role: 'user',
      canManageSystem: false,
      canApproveAccess: false,
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue(identity),
    } as unknown as LdapService;
    const auditService = { record: jest.fn().mockResolvedValue(undefined) };
    const expiresAt = new Date('2030-01-01T00:00:00Z');
    const trustedDevices = {
      consumeGrant: jest.fn().mockResolvedValue({
        token: 'S'.repeat(43),
        expiresAt,
        deviceId: '550e8400-e29b-41d4-a716-446655440000',
        deviceName: 'WORKSTATION-1',
        sessionId: '550e8400-e29b-41d4-a716-446655440001',
      }),
    };
    const response = {
      clearCookie: jest.fn(),
      cookie: jest.fn(),
      setHeader: jest.fn(),
      redirect: jest.fn(),
    } as unknown as Response;
    const controller = new LdapController(
      ldapService,
      auditService as never,
      trustedDevices as never,
    );

    await controller.completeTrustedDeviceLogin(
      'petrov',
      '01:23',
      'G'.repeat(43),
      undefined,
      '127.0.0.1',
      response,
    );

    expect(auditService.record).toHaveBeenCalledTimes(1);
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'USER_LOGIN_SUCCEEDED',
        actorUsername: 'petrov',
        resultCode: 'SUCCESS',
        sessionId: '550e8400-e29b-41d4-a716-446655440001',
      }),
    );
  });

  it('returns explicit null presence fields for a software-certificate session', async () => {
    const identity: LdapUserIdentity = {
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees'],
      role: 'user',
      canManageSystem: false,
      canApproveAccess: false,
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue(identity),
    } as unknown as LdapService;
    const expiresAt = new Date('2030-01-01T00:00:00Z');
    const trustedDevices = {
      consumeGrant: jest.fn().mockResolvedValue({
        token: 'S'.repeat(43),
        expiresAt,
        deviceId: '550e8400-e29b-41d4-a716-446655440000',
        deviceName: 'WORKSTATION-1',
      }),
    };
    const json = jest.fn();
    const response = {
      clearCookie: jest.fn(),
      status: jest.fn().mockReturnValue({ json }),
    } as unknown as Response;
    const controller = new LdapController(
      ldapService,
      undefined,
      trustedDevices as never,
    );

    await controller.completeTrustedDeviceLogin(
      'petrov',
      '01:23',
      'G'.repeat(43),
      undefined,
      '::1',
      response,
      'application/json',
      {
        clientCertificateKind: 'SOFTWARE_CERTIFICATE',
      } as AuthenticatedRequest,
    );

    expect(trustedDevices.consumeGrant).toHaveBeenCalledWith(
      'G'.repeat(43),
      'petrov',
      '01:23',
      '::1',
      false,
      true,
    );
    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({
        sessionToken: 'S'.repeat(43),
        presenceToken: null,
        presenceExpiresAt: null,
      }),
    );
  });

  it('exchanges an agent token for a browser session without a client certificate', async () => {
    const identity: LdapUserIdentity = {
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees'],
      role: 'user',
      canManageSystem: false,
      canApproveAccess: false,
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue(identity),
    } as unknown as LdapService;
    const expiresAt = new Date('2030-01-01T00:00:00Z');
    const trustedDevices = {
      exchangeSessionToken: jest.fn().mockResolvedValue({
        token: 'R'.repeat(43),
        expiresAt,
        username: 'petrov',
      }),
    };
    const response = {
      cookie: jest.fn(),
      setHeader: jest.fn(),
      redirect: jest.fn(),
    } as unknown as Response;
    const controller = new LdapController(
      ldapService,
      undefined,
      trustedDevices as never,
    );

    await controller.completeBrowserSessionLogin(
      'S'.repeat(43),
      '127.0.0.1',
      response,
    );

    expect(trustedDevices.exchangeSessionToken).toHaveBeenCalledWith(
      'S'.repeat(43),
      '127.0.0.1',
    );
    expect(response.cookie).toHaveBeenCalledWith(
      'pam_device_session',
      'R'.repeat(43),
      expect.objectContaining({ httpOnly: true, secure: true }),
    );
    expect(response.redirect).toHaveBeenCalledWith(303, '/ldap/access-console');
  });

  it('rejects a certificate without the system administrator role', async () => {
    const identity: LdapUserIdentity = {
      username: 'ivanov',
      displayName: 'Ivan Ivanov',
      groups: [],
      role: 'user',
      canManageSystem: false,
      canApproveAccess: false,
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue(identity),
    } as unknown as LdapService;
    const response = {
      redirect: jest.fn(),
    } as unknown as Response;
    const controller = new LdapController(ldapService);

    await expect(
      controller.completeAdministratorLogin('ivanov', response),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(response.redirect).not.toHaveBeenCalled();
  });

  it('serves the administrator console after validating a system administrator', async () => {
    const identity: LdapUserIdentity = {
      username: 'admin2',
      displayName: 'Second Admin',
      groups: ['admins'],
      role: 'user',
      canManageSystem: true,
      canApproveAccess: false,
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue(identity),
    } as unknown as LdapService;
    const response = {
      setHeader: jest.fn(),
      sendFile: jest.fn(),
    } as unknown as Response;
    const controller = new LdapController(ldapService);

    await controller.renderAdministratorConsole('admin2', response);

    expect(ldapService.findIdentity).toHaveBeenCalledWith('admin2');
    expect(response.setHeader).toHaveBeenCalledWith(
      'Content-Security-Policy',
      expect.stringContaining("script-src 'self'"),
    );
    expect(response.sendFile).toHaveBeenCalledWith(
      expect.stringMatching(/[\\/]frontend[\\/]dist[\\/]index\.html$/),
    );
  });

  it.each([
    {
      username: 'admin1',
      canManageSystem: true,
      canApproveAccess: false,
      expectedLocation: '/ldap/admin-console',
    },
    {
      username: 'admin2',
      canManageSystem: true,
      canApproveAccess: false,
      expectedLocation: '/ldap/admin-console',
    },
    {
      username: 'approver1',
      canManageSystem: false,
      canApproveAccess: true,
      expectedLocation: '/ldap/approver-console',
    },
    {
      username: 'petrov',
      canManageSystem: false,
      canApproveAccess: false,
      expectedLocation: '/ldap/access-console',
    },
  ])(
    'routes $username to $expectedLocation after certificate authentication',
    async ({
      username,
      canManageSystem,
      canApproveAccess,
      expectedLocation,
    }) => {
      const identity: LdapUserIdentity = {
        username,
        displayName: username,
        groups: [],
        role: 'user',
        canManageSystem,
        canApproveAccess,
      };
      const ldapService = {
        findIdentity: jest.fn().mockResolvedValue(identity),
      } as unknown as LdapService;
      const response = {
        redirect: jest.fn(),
      } as unknown as Response;
      const controller = new LdapController(ldapService);

      await controller.completeLogin(username, response);

      expect(response.redirect).toHaveBeenCalledWith(303, expectedLocation);
    },
  );

  it('confirms administrator presence for any system administrator', async () => {
    const identity: LdapUserIdentity = {
      username: 'admin2',
      displayName: 'Second Admin',
      groups: ['admins'],
      role: 'user',
      canManageSystem: true,
      canApproveAccess: false,
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue(identity),
    } as unknown as LdapService;
    const controller = new LdapController(ldapService);

    await expect(
      controller.verifyAdministratorPresence('admin2'),
    ).resolves.toEqual({ present: true });
  });

  it('confirms a session lease with a rotating hardware-token marker', async () => {
    expect(
      Reflect.getMetadata(
        '__httpCode__',
        LdapController.prototype.confirmHardwareTokenPresence,
      ),
    ).toBe(200);
    const nextPresenceToken = 'N'.repeat(43);
    const trustedDevices = {
      confirmTokenPresence: jest.fn().mockResolvedValue({
        sessionId: 'session-id',
        expiresAt: new Date('2030-01-01T00:00:00Z'),
        presenceToken: nextPresenceToken,
      }),
    };
    const controller = new LdapController(
      {} as LdapService,
      undefined,
      trustedDevices as never,
    );
    await expect(
      controller.confirmHardwareTokenPresence(
        'P'.repeat(43),
        '192.0.2.10',
      ),
    ).resolves.toEqual({
      present: true,
      expiresAt: '2030-01-01T00:00:00.000Z',
      presenceToken: nextPresenceToken,
    });
    expect(trustedDevices.confirmTokenPresence).toHaveBeenCalledWith(
      'P'.repeat(43),
      '192.0.2.10',
    );
  });

  it('does not accept a presence request without a marker', async () => {
    const controller = new LdapController({} as LdapService, undefined, {
      confirmTokenPresence: jest.fn(),
    } as never);

    await expect(
      controller.confirmHardwareTokenPresence(
        undefined,
        '192.0.2.10',
      ),
    ).rejects.toBeInstanceOf(UnauthorizedException);
  });
});
