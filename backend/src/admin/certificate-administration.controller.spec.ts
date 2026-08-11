import { BadRequestException, ForbiddenException } from '@nestjs/common';
import { Test } from '@nestjs/testing';

import { CertificateRevocationService } from '../auth/certificate-revocation.service';
import { LdapService } from '../ldap/ldap.service';
import { CertificateAdministrationController } from './certificate-administration.controller';
import { CertificateAdministrationService } from './certificate-administration.service';

describe('CertificateAdministrationController', () => {
  const administrationService = {
    findKnownCertificates: jest.fn(),
    revoke: jest.fn(),
    restore: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };
  let controller: CertificateAdministrationController;

  beforeEach(async () => {
    jest.clearAllMocks();

    const module = await Test.createTestingModule({
      controllers: [CertificateAdministrationController],
      providers: [
        {
          provide: CertificateAdministrationService,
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

    controller = module.get(CertificateAdministrationController);
  });

  it('returns revocations to a system administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });
    administrationService.findKnownCertificates.mockResolvedValue([
      { status: 'ACTIVE' },
    ]);

    await expect(controller.list('admin1')).resolves.toEqual([
      { status: 'ACTIVE' },
    ]);
  });

  it('rejects a non-administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      role: 'user',
      groups: ['employees'],
      canManageSystem: false,
    });

    await expect(controller.list('petrov')).rejects.toBeInstanceOf(
      ForbiddenException,
    );
  });

  it('prevents revocation of the current session certificate', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });
    await expect(
      controller.revoke('admin1', '01:AB:CD', '127.0.0.1', {
        serialNumber: '01ABCD',
      }),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(administrationService.revoke).not.toHaveBeenCalled();
  });
});
