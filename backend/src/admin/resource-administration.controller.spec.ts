import { ForbiddenException } from '@nestjs/common';
import { Test } from '@nestjs/testing';

import { DemoCertificateRevocationService } from '../auth/demo-certificate-revocation.service';
import { LdapService } from '../ldap/ldap.service';
import { ResourceAdministrationController } from './resource-administration.controller';
import { AdministratorStationGuard } from '../auth/administrator-station.guard';
import { ResourceAdministrationService } from './resource-administration.service';
import { CredentialRotationService } from './credential-rotation.service';

describe('ResourceAdministrationController', () => {
  const administrationService = {
    list: jest.fn(),
    listCredentialReferences: jest.fn(),
    analyzeTarget: jest.fn(),
    create: jest.fn(),
    update: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };
  const credentialRotationService = {
    list: jest.fn(),
    rotate: jest.fn(),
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
          provide: CredentialRotationService,
          useValue: credentialRotationService,
        },
        {
          provide: LdapService,
          useValue: ldapService,
        },
        {
          provide: DemoCertificateRevocationService,
          useValue: {
            isRevoked: jest.fn().mockResolvedValue(false),
          },
        },
      ],
    })
      .overrideGuard(AdministratorStationGuard)
      .useValue({ canActivate: jest.fn().mockReturnValue(true) })
      .compile();

    controller = module.get(ResourceAdministrationController);
  });

  it('returns the full catalog to a system administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });
    administrationService.list.mockResolvedValue([{ code: 'test-app' }]);

    await expect(controller.list('admin1')).resolves.toEqual([
      { code: 'test-app' },
    ]);
  });

  it('rejects resource administration for an ordinary user', async () => {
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

  it('analyzes a target URL for a system administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });
    administrationService.analyzeTarget.mockResolvedValue({
      connectorType: 'grafana_basic_proxy',
      credentialReferences: [],
    });

    await expect(
      controller.analyzeTarget('admin1', {
        targetUrl: 'https://192.168.56.11:8443/grafana/',
      }),
    ).resolves.toMatchObject({ connectorType: 'grafana_basic_proxy' });
    expect(administrationService.analyzeTarget).toHaveBeenCalledWith(
      'https://192.168.56.11:8443/grafana/',
      undefined,
    );
  });
});
