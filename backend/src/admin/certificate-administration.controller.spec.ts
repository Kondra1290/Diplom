import { BadRequestException, ForbiddenException } from '@nestjs/common';
import { Test } from '@nestjs/testing';

import { CertificateRevocationService } from '../auth/certificate-revocation.service';
import { LdapService } from '../ldap/ldap.service';
import { CertificateAdministrationController } from './certificate-administration.controller';
import { CertificateAdministrationService } from './certificate-administration.service';

describe('CertificateAdministrationController', () => {
  const administrationService = {
    findRecent: jest.fn(),
    parseCertificate: jest.fn(),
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

  it('returns revocations to an LDAP administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'ivanov',
      role: 'admin',
      groups: ['password-manager-admins'],
    });
    administrationService.findRecent.mockResolvedValue([{ active: true }]);

    await expect(controller.list('ivanov')).resolves.toEqual([
      { active: true },
    ]);
  });

  it('rejects a non-administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      role: 'user',
      groups: ['employees'],
    });

    await expect(controller.list('petrov')).rejects.toBeInstanceOf(
      ForbiddenException,
    );
  });

  it('prevents revocation of the current session certificate', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'ivanov',
      role: 'admin',
      groups: ['password-manager-admins'],
    });
    administrationService.parseCertificate.mockReturnValue({
      serialNumber: '01ABCD',
      commonName: 'ivanov',
    });

    await expect(
      controller.revoke('ivanov', '01:AB:CD', '127.0.0.1', {
        certificatePem: 'certificate',
        reason: 'Compromised',
      }),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(administrationService.revoke).not.toHaveBeenCalled();
  });
});
