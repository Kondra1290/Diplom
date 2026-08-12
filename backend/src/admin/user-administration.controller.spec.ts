import { BadRequestException, ForbiddenException } from '@nestjs/common';
import { Test } from '@nestjs/testing';

import { CertificateRevocationService } from '../auth/certificate-revocation.service';
import { LdapService } from '../ldap/ldap.service';
import { UserAdministrationController } from './user-administration.controller';
import { UserAdministrationService } from './user-administration.service';

describe('UserAdministrationController', () => {
  const administrationService = {
    list: jest.fn(),
    create: jest.fn(),
    updateAccess: jest.fn(),
    remove: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };
  let controller: UserAdministrationController;

  beforeEach(async () => {
    jest.clearAllMocks();

    const module = await Test.createTestingModule({
      controllers: [UserAdministrationController],
      providers: [
        {
          provide: UserAdministrationService,
          useValue: administrationService,
        },
        {
          provide: LdapService,
          useValue: ldapService,
        },
        {
          provide: CertificateRevocationService,
          useValue: {
            isRevoked: jest.fn().mockResolvedValue(false),
          },
        },
      ],
    }).compile();

    controller = module.get(UserAdministrationController);
  });

  it('allows a dedicated system administrator to list users', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });
    administrationService.list.mockResolvedValue([{ username: 'petrov' }]);

    await expect(controller.list('admin1')).resolves.toEqual([
      { username: 'petrov' },
    ]);
  });

  it('rejects user administration for an ordinary user', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      role: 'user',
      groups: ['employees'],
      canManageSystem: false,
    });

    await expect(controller.list('petrov')).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(administrationService.list).not.toHaveBeenCalled();
  });

  it('rejects a privileged resource user without system-management rights', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'ivanov',
      role: 'admin',
      groups: ['privileged-resource-users'],
      canManageSystem: false,
    });

    await expect(controller.list('ivanov')).rejects.toBeInstanceOf(
      ForbiddenException,
    );
  });

  it('prevents a system administrator from deleting the current identity', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });

    await expect(
      controller.remove('admin1', '127.0.0.1', 'admin1'),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(administrationService.remove).not.toHaveBeenCalled();
  });

  it('allows a system administrator to update resource access', async () => {
    const actor = {
      username: 'admin1',
      role: 'user' as const,
      groups: ['admins'],
      canManageSystem: true,
    };
    const input = {
      resourceAccesses: [
        {
          resourceCode: 'postgres-demo',
          accessLevel: 'read_only' as const,
        },
      ],
    };
    ldapService.findIdentity.mockResolvedValue(actor);
    administrationService.updateAccess.mockResolvedValue({
      username: 'petrov',
      postgresAccess: 'read_only',
    });

    await expect(
      controller.updateAccess('admin1', '127.0.0.1', 'petrov', input),
    ).resolves.toEqual({
      username: 'petrov',
      postgresAccess: 'read_only',
    });
    expect(administrationService.updateAccess).toHaveBeenCalledWith(
      'petrov',
      input,
      { actor, ipAddress: '127.0.0.1' },
    );
  });
});
