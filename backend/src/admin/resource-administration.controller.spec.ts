import { ForbiddenException } from '@nestjs/common';
import { Test } from '@nestjs/testing';

import { CertificateRevocationService } from '../auth/certificate-revocation.service';
import { LdapService } from '../ldap/ldap.service';
import { ResourceAdministrationController } from './resource-administration.controller';
import { ResourceAdministrationService } from './resource-administration.service';

describe('ResourceAdministrationController', () => {
  const administrationService = {
    list: jest.fn(),
    create: jest.fn(),
    update: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };
  let controller: ResourceAdministrationController;

  beforeEach(async () => {
    jest.clearAllMocks();

    const module = await Test.createTestingModule({
      controllers: [ResourceAdministrationController],
      providers: [
        {
          provide: ResourceAdministrationService,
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

    controller = module.get(ResourceAdministrationController);
  });

  it('returns the full catalog to an LDAP administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'ivanov',
      role: 'admin',
      groups: ['password-manager-admins'],
    });
    administrationService.list.mockResolvedValue([{ code: 'test-app' }]);

    await expect(controller.list('ivanov')).resolves.toEqual([
      { code: 'test-app' },
    ]);
  });

  it('rejects resource administration for an ordinary user', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      role: 'user',
      groups: ['employees'],
    });

    await expect(controller.list('petrov')).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(administrationService.list).not.toHaveBeenCalled();
  });
});
