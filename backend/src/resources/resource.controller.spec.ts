import { Test, TestingModule } from '@nestjs/testing';

import { DemoCertificateRevocationService } from '../auth/demo-certificate-revocation.service';
import { OpaService } from '../integrations/opa.service';
import { LdapService } from '../ldap/ldap.service';
import { ResourceController } from './resource.controller';
import { ResourceService } from './resource.service';

describe('ResourceController', () => {
  let controller: ResourceController;
  const resourceService = {
    listActive: jest.fn(),
    listUserAccessPolicies: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };
  const opaService = {
    isAllowed: jest.fn(),
  };

  beforeEach(async () => {
    jest.clearAllMocks();
    resourceService.listUserAccessPolicies.mockResolvedValue(new Map());

    const module: TestingModule = await Test.createTestingModule({
      controllers: [ResourceController],
      providers: [
        {
          provide: DemoCertificateRevocationService,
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
        allowedAction: 'open_session',
      },
      {
        code: 'test-app',
        name: 'Тестовое приложение',
        description: null,
        allowedAction: 'open_session',
      },
    ]);
    opaService.isAllowed.mockImplementation(({ resource }) =>
      Promise.resolve(resource === 'test-app'),
    );

    await expect(
      controller.list('petrov', '::ffff:127.0.0.1'),
    ).resolves.toEqual([
      expect.objectContaining({ code: 'test-app', availableNow: true }),
    ]);
    expect(opaService.isAllowed).toHaveBeenCalledTimes(2);
    expect(opaService.isAllowed).toHaveBeenCalledWith(
      expect.objectContaining({
        request: {
          ip_address: '127.0.0.1',
          requested_at: expect.any(String) as string,
        },
      }),
    );
  });

  it('keeps an explicitly assigned resource selectable outside current policy conditions', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['resource-test-app-users'],
      role: 'user',
    });
    resourceService.listActive.mockResolvedValue([
      {
        code: 'test-app',
        name: 'Тестовое приложение',
        description: null,
        allowedAction: 'open_session',
      },
    ]);
    resourceService.listUserAccessPolicies.mockResolvedValue(
      new Map([
        [
          'test-app',
          {
            allowedCidrs: ['127.0.0.0/8'],
            timezone: 'Europe/Moscow',
            startHour: 8,
            endHour: 18,
            allowedWeekdays: ['Monday'],
          },
        ],
      ]),
    );
    opaService.isAllowed.mockResolvedValue(false);

    await expect(controller.list('petrov', '127.0.0.1')).resolves.toEqual([
      expect.objectContaining({ code: 'test-app', availableNow: false }),
    ]);
  });

  it('returns no protected resources to a system management identity', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      displayName: 'Admin User',
      groups: ['admins', 'employees'],
      role: 'user',
      canManageSystem: true,
    });

    await expect(controller.list('admin1', '127.0.0.1')).resolves.toEqual([]);
    expect(resourceService.listActive).not.toHaveBeenCalled();
    expect(opaService.isAllowed).not.toHaveBeenCalled();
  });
});
