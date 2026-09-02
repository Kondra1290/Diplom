/* eslint-disable @typescript-eslint/unbound-method */
import { ForbiddenException } from '@nestjs/common';
import type { Response } from 'express';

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
});
