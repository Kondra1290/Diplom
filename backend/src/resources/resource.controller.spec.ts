import { Test, TestingModule } from '@nestjs/testing';

import { CertificateRevocationService } from '../auth/certificate-revocation.service';
import { OpaService } from '../integrations/opa.service';
import { LdapService } from '../ldap/ldap.service';
import { ResourceController } from './resource.controller';
import { ResourceService } from './resource.service';

describe('ResourceController', () => {
  let controller: ResourceController;
  const resourceService = {
    listActive: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };
  const opaService = {
    isAllowed: jest.fn(),
  };

  beforeEach(async () => {
    jest.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      controllers: [ResourceController],
      providers: [
        {
          provide: CertificateRevocationService,
          useValue: {
            isRevoked: jest.fn().mockResolvedValue(false),
          },
        },
        {
          provide: ResourceService,
          useValue: resourceService,
        },
        {
          provide: LdapService,
          useValue: ldapService,
        },
        {
          provide: OpaService,
          useValue: opaService,
        },
      ],
    }).compile();

    controller = module.get<ResourceController>(ResourceController);
  });

  it('returns only resources allowed by OPA', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees'],
      role: 'user',
    });
    resourceService.listActive.mockResolvedValue([
      {
        code: 'admin-panel',
        name: 'Панель администратора',
        description: null,
        allowedAction: 'read_secret',
      },
      {
        code: 'test-app',
        name: 'Тестовое приложение',
        description: null,
        allowedAction: 'read_secret',
      },
    ]);
    opaService.isAllowed.mockImplementation(({ resource }) =>
      Promise.resolve(resource === 'test-app'),
    );

    await expect(controller.list('petrov')).resolves.toEqual([
      expect.objectContaining({ code: 'test-app' }),
    ]);
    expect(opaService.isAllowed).toHaveBeenCalledTimes(2);
  });
});
