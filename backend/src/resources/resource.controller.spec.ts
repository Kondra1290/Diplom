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
    listOperationalHealth: jest.fn(),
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
    resourceService.listOperationalHealth.mockResolvedValue(new Map());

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
    resourceService.listOperationalHealth.mockResolvedValue(
      new Map([
        [
          'test-app',
          {
            status: 'HEALTHY',
            message: 'Ресурс отвечает на техническую проверку',
            checkedAt: '2026-10-24T10:00:00.000Z',
          },
        ],
      ]),
    );

    await expect(controller.list('petrov')).resolves.toEqual([
      expect.objectContaining({
        code: 'test-app',
        availableNow: true,
        operationalStatus: 'HEALTHY',
        operationalMessage: 'Ресурс отвечает на техническую проверку',
        operationalCheckedAt: '2026-10-24T10:00:00.000Z',
      }),
    ]);
    expect(resourceService.listOperationalHealth).toHaveBeenCalledWith([
      'test-app',
    ]);
    expect(opaService.isAllowed).toHaveBeenCalledTimes(2);
    expect(opaService.isAllowed).toHaveBeenCalledWith(
      expect.objectContaining({
        request: {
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

    await expect(controller.list('petrov')).resolves.toEqual([
      expect.objectContaining({ code: 'test-app', availableNow: false }),
    ]);
  });

  it('does not expose internal routing, network policy, or credential references', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      displayName: 'Petr Petrov',
      groups: ['employees'],
      role: 'user',
    });
    resourceService.listActive.mockResolvedValue([
      {
        code: 'grafana',
        name: 'Grafana',
        description: 'Monitoring',
        allowedAction: 'open_session',
        connectorType: 'grafana_basic_proxy',
        connectorProfileCode: 'grafana-v1',
        targetUrl: 'https://192.168.56.11:8443/grafana/',
        credentialReferenceId: 'internal-credential-id',
        sessionTtlSeconds: 300,
        approvalRequired: true,
        criticalResource: false,
        approvalTtlSeconds: 60,
        active: true,
        accessAllowedCidrs: ['192.168.56.0/24'],
        accessTimezone: 'Europe/Moscow',
        accessStartHour: 8,
        accessEndHour: 23,
        accessAllowedWeekdays: ['Monday'],
      },
    ]);
    opaService.isAllowed.mockResolvedValue(true);

    const result = await controller.list('petrov');

    expect(result).toEqual([
      expect.objectContaining({
        code: 'grafana',
        connectorType: 'grafana_basic_proxy',
      }),
    ]);
    expect(result[0]).not.toHaveProperty('targetUrl');
    expect(result[0]).not.toHaveProperty('accessAllowedCidrs');
    expect(result[0]).not.toHaveProperty('credentialReferenceId');
    expect(result[0]).not.toHaveProperty('connectorProfileCode');
    expect(result[0]).not.toHaveProperty('accessTimezone');
  });

  it('returns no protected resources to a system management identity', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      displayName: 'Admin User',
      groups: ['admins', 'employees'],
      role: 'user',
      canManageSystem: true,
    });

    await expect(controller.list('admin1')).resolves.toEqual([]);
    expect(resourceService.listActive).not.toHaveBeenCalled();
    expect(opaService.isAllowed).not.toHaveBeenCalled();
  });
});
