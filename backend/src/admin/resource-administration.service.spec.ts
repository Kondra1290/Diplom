import { ConflictException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { AccessSessionService } from '../access/access-session.service';
import { DemoResourceDependencyAdapterService } from '../access/demo-resource-dependency-adapter.service';
import { TargetMtlsHttpService } from '../access/target-mtls-http.service';
import { CredentialReference } from '../resources/credential-reference.entity';
import { ManagedAccountDependency } from '../resources/managed-account-dependency.entity';
import { ResourceAdministrationService } from './resource-administration.service';
import { CredentialRotationJob } from './credential-rotation.entity';
import { ConnectorProfileRegistryService } from '../access/connector-profile-registry.service';

describe('ResourceAdministrationService', () => {
  const credentialReferenceId = '11111111-1111-4111-8111-111111111111';
  const repository = {
    find: jest.fn(),
    findOneBy: jest.fn(),
    create: jest.fn(),
    save: jest.fn(),
  };
  const credentialRepository = {
    find: jest.fn(),
    findOneBy: jest.fn(),
  };
  const rotationRepository = {
    findOneBy: jest.fn(),
  };
  const dependencyRepository = {
    find: jest.fn(),
    delete: jest.fn(),
    save: jest.fn(),
    create: jest.fn((value: object) => value),
  };
  const entityManager = {
    getRepository: jest.fn((entity: unknown) =>
      entity === CredentialReference
        ? credentialRepository
        : entity === ManagedAccountDependency
          ? dependencyRepository
          : entity === CredentialRotationJob
            ? rotationRepository
            : repository,
    ),
  };
  const dataSource = {
    getRepository: jest.fn((entity: unknown) =>
      entity === CredentialReference
        ? credentialRepository
        : entity === ManagedAccountDependency
          ? dependencyRepository
          : entity === CredentialRotationJob
            ? rotationRepository
            : repository,
    ),
    transaction: jest.fn(
      (operation: (manager: typeof entityManager) => unknown) =>
        operation(entityManager),
    ),
  };
  const auditService = {
    record: jest.fn(),
  };
  const accessSessionService = {
    closeResourceSessions: jest.fn(),
  };
  const targetMtlsHttpService = {
    request: jest.fn(),
  };
  const demoDependencyAdapter = {
    supports: jest.fn(() => true),
    validateTarget: jest.fn(),
  };
  let service: ResourceAdministrationService;

  beforeEach(async () => {
    jest.clearAllMocks();
    targetMtlsHttpService.request.mockReset();
    accessSessionService.closeResourceSessions.mockResolvedValue(0);
    rotationRepository.findOneBy.mockResolvedValue(null);
    const credentialReference = {
      id: credentialReferenceId,
      label: 'Reports account',
      vaultMount: 'secret',
      vaultPath: 'resources/reports',
      connectorType: 'http_basic',
      targetUrl: 'https://192.168.56.11:8443/reports/',
      active: true,
      accountType: 'SERVICE_SIMPLE',
      dependencyMode: 'NONE',
      rotationEnabled: true,
      rotationIntervalSeconds: 86400,
      lastRotationAt: null,
      nextRotationAt: null,
      lastVerifiedAt: null,
      verificationStatus: 'UNKNOWN',
      verificationError: null,
    };
    credentialRepository.findOneBy.mockResolvedValue(credentialReference);
    credentialRepository.find.mockResolvedValue([credentialReference]);
    dependencyRepository.find.mockResolvedValue([]);
    repository.find.mockResolvedValue([]);

    const module = await Test.createTestingModule({
      providers: [
        ResourceAdministrationService,
        ConnectorProfileRegistryService,
        {
          provide: DataSource,
          useValue: dataSource,
        },
        {
          provide: AuditService,
          useValue: auditService,
        },
        {
          provide: AccessSessionService,
          useValue: accessSessionService,
        },
        {
          provide: TargetMtlsHttpService,
          useValue: targetMtlsHttpService,
        },
        {
          provide: DemoResourceDependencyAdapterService,
          useValue: demoDependencyAdapter,
        },
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((name: string) => {
              if (name === 'ACCESS_TARGET_ALLOWLIST') {
                return '192.168.56.11:8443,192.168.56.11:5432,192.168.56.11:5433';
              }
              if (name === 'PGHOST') return '192.168.56.11';
              if (name === 'PGPORT') return '5432';
              return undefined;
            }),
          },
        },
      ],
    }).compile();

    service = module.get(ResourceAdministrationService);
  });

  it('creates a catalog resource and audit event atomically', async () => {
    const createdAt = new Date('2026-07-30T12:00:00Z');
    repository.findOneBy.mockResolvedValue(null);
    repository.create.mockImplementation((value: Record<string, unknown>) => ({
      ...value,
    }));
    repository.save.mockImplementation((value: Record<string, unknown>) =>
      Promise.resolve({
        ...value,
        createdAt,
        updatedAt: createdAt,
      }),
    );

    const result = await service.create(
      {
        code: 'reports',
        name: 'Reports',
        credentialReferenceId,
        connectorType: 'http_basic',
        targetUrl: 'https://192.168.56.11:8443/reports/',
      },
      {
        actor: {
          username: 'ivanov',
          displayName: 'Ivan Ivanov',
          role: 'admin',
          groups: ['privileged-resource-users'],
        },
        ipAddress: '127.0.0.1',
      },
    );

    expect(result).toMatchObject({
      code: 'reports',
      credentialReference: {
        id: credentialReferenceId,
        label: 'Reports account',
      },
      active: true,
    });
    expect(result).not.toHaveProperty('vaultMount');
    expect(result).not.toHaveProperty('vaultPath');
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'RESOURCE_CREATED',
        actorUsername: 'ivanov',
        objectName: 'reports',
      }),
      entityManager,
    );
  });

  it('forces locked approval for a privileged credential reference', async () => {
    const createdAt = new Date('2026-08-26T12:00:00Z');
    repository.findOneBy.mockResolvedValue(null);
    credentialRepository.findOneBy.mockResolvedValue({
      id: credentialReferenceId,
      label: 'Emergency administrator',
      vaultMount: 'secret',
      vaultPath: 'resources/emergency',
      connectorType: 'http_basic',
      targetUrl: 'https://192.168.56.11:8443/reports/',
      active: true,
      accountType: 'INTERACTIVE_ADMIN',
    });
    repository.create.mockImplementation((value: Record<string, unknown>) => ({
      ...value,
    }));
    repository.save.mockImplementation((value: Record<string, unknown>) =>
      Promise.resolve({ ...value, createdAt, updatedAt: createdAt }),
    );

    await expect(
      service.create(
        {
          code: 'emergency-console',
          name: 'Emergency console',
          credentialReferenceId,
          connectorType: 'http_basic',
          targetUrl: 'https://192.168.56.11:8443/reports/',
          approvalRequired: false,
        },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'user',
            groups: ['admins'],
            canManageSystem: true,
          },
        },
      ),
    ).resolves.toMatchObject({
      approvalRequired: true,
      criticalResource: true,
      approvalPolicyLocked: true,
    });
  });

  it('forces static credentials even for a legacy caller that sends dynamicAccounts', async () => {
    const postgresReference = {
      id: credentialReferenceId,
      label: 'PostgreSQL superuser',
      vaultMount: 'secret',
      vaultPath: 'postgres-superuser-test',
      connectorType: 'postgres_broker',
      targetUrl: 'postgresql://192.168.56.11:5433/protected_resource_demo',
      active: true,
      accountType: 'EMERGENCY',
    };
    repository.findOneBy.mockResolvedValue(null);
    credentialRepository.findOneBy.mockResolvedValue(postgresReference);
    credentialRepository.find.mockResolvedValue([postgresReference]);

    await expect(
      service.create(
        {
          code: 'postgres-superuser-test',
          name: 'PostgreSQL superuser',
          credentialReferenceId,
          connectorType: 'postgres_broker',
          connectorProfileCode: 'postgres-v1',
          targetUrl: 'postgresql://192.168.56.11:5433/protected_resource_demo',
          dynamicAccounts: true,
        } as Parameters<typeof service.create>[0] & {
          dynamicAccounts: boolean;
        },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'user',
            groups: ['admins'],
            canManageSystem: true,
          },
        },
      ),
    ).resolves.toMatchObject({ dynamicAccounts: false });
    expect(repository.save).toHaveBeenCalledWith(
      expect.objectContaining({ dynamicAccounts: false }),
    );
  });

  it('lists only opaque credential identifiers and labels', async () => {
    credentialRepository.find.mockResolvedValue([
      {
        id: credentialReferenceId,
        label: 'Reports account',
        vaultMount: 'secret',
        vaultPath: 'resources/private-path',
        connectorType: 'http_basic',
        targetUrl: 'https://192.168.56.11:8443/reports/',
        active: true,
      },
    ]);

    await expect(service.listCredentialReferences()).resolves.toEqual([
      {
        id: credentialReferenceId,
        label: 'Reports account',
        ownerUsername: null,
      },
    ]);
  });

  it('detects a connector and exposes only accounts registered for the URL', async () => {
    await expect(
      service.analyzeTarget('https://192.168.56.11:8443/reports'),
    ).resolves.toEqual({
      targetUrl: 'https://192.168.56.11:8443/reports/',
      connectorType: 'http_basic',
      connectorLabel: 'HTTP Basic',
      suggestedConnectorType: 'http_basic',
      suggestedConnectorLabel: 'HTTP Basic',
      credentialReferences: [
        { id: credentialReferenceId, label: 'Reports account' },
      ],
    });
    expect(targetMtlsHttpService.request).not.toHaveBeenCalled();
  });

  it('accepts a credential-free PostgreSQL target with a trailing slash', async () => {
    await expect(
      service.analyzeTarget(
        'postgresql://127.0.0.1:5432/protected_resource_demo/',
      ),
    ).resolves.toMatchObject({
      connectorType: 'postgres_broker',
      suggestedConnectorType: 'postgres_broker',
      credentialReferences: [],
    });
  });

  it('accepts an allowlisted remote credential-free PostgreSQL target', async () => {
    await expect(
      service.analyzeTarget(
        'postgresql://192.168.56.11:5433/protected_resource_demo/',
      ),
    ).resolves.toMatchObject({
      connectorType: 'postgres_broker',
      suggestedConnectorType: 'postgres_broker',
      credentialReferences: [],
    });
  });

  it('rejects the PAM database endpoint even if it is accidentally allowlisted', async () => {
    await expect(
      service.analyzeTarget(
        'postgresql://192.168.56.11:5432/protected_resource_demo/',
      ),
    ).rejects.toThrow(
      'PostgreSQL broker target must be the credential-free demonstration database from ACCESS_TARGET_ALLOWLIST',
    );
  });

  it('rejects a remote PostgreSQL target absent from the allowlist', async () => {
    await expect(
      service.analyzeTarget(
        'postgresql://192.168.56.99:5432/protected_resource_demo/',
      ),
    ).rejects.toThrow(
      'PostgreSQL broker target must be the credential-free demonstration database from ACCESS_TARGET_ALLOWLIST',
    );
  });

  it('detects Grafana from its mTLS health endpoint when no profile exists yet', async () => {
    credentialRepository.find.mockResolvedValue([]);
    targetMtlsHttpService.request
      .mockRejectedValueOnce(new Error('manifest is absent'))
      .mockRejectedValueOnce(new Error('global manifest is absent'))
      .mockResolvedValueOnce({
        data: { database: 'ok', version: '12.0.0' },
      });

    await expect(
      service.analyzeTarget('https://192.168.56.11:8443/grafana/'),
    ).resolves.toMatchObject({
      connectorType: 'grafana_basic_proxy',
      connectorLabel: 'Grafana',
      suggestedConnectorType: 'grafana_basic_proxy',
      suggestedConnectorLabel: 'Grafana',
      credentialReferences: [],
    });
    expect(targetMtlsHttpService.request).toHaveBeenCalledTimes(3);
  });

  it('rejects a duplicate resource code', async () => {
    repository.findOneBy.mockResolvedValue({ code: 'reports' });

    await expect(
      service.create(
        {
          code: 'reports',
          name: 'Reports',
          credentialReferenceId,
          connectorType: 'http_basic',
          targetUrl: 'https://192.168.56.11:8443/reports/',
        },
        {
          actor: {
            username: 'ivanov',
            displayName: 'Ivan Ivanov',
            role: 'admin',
            groups: ['privileged-resource-users'],
          },
        },
      ),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(repository.save).not.toHaveBeenCalled();
    expect(auditService.record).not.toHaveBeenCalled();
  });

  it('preserves an approved disabled policy while editing a protected admin resource', async () => {
    repository.findOneBy.mockResolvedValue({
      code: 'grafana-admin-test',
      name: 'Grafana admin',
      description: null,
      vaultMount: 'secret',
      vaultPath: 'grafana-admin-test',
      credentialReferenceId,
      allowedAction: 'open_session',
      connectorType: 'grafana_basic_proxy',
      connectorProfileCode: 'grafana-v1',
      connectorConfig: {},
      targetUrl: 'https://192.168.56.11:8443/grafana/',
      sessionTtlSeconds: 300,
      approvalRequired: false,
      criticalResource: true,
      approvalPolicyLocked: true,
      approvalTtlSeconds: 900,
      dynamicAccounts: false,
      active: true,
      accessAllowedCidrs: ['0.0.0.0/0', '::/0'],
      accessTimezone: 'Europe/Moscow',
      accessStartHour: 0,
      accessEndHour: 24,
      accessAllowedWeekdays: [
        'Monday',
        'Tuesday',
        'Wednesday',
        'Thursday',
        'Friday',
        'Saturday',
        'Sunday',
      ],
      createdAt: new Date('2026-08-01T12:00:00Z'),
      updatedAt: new Date('2026-08-01T12:00:00Z'),
    });
    credentialRepository.findOneBy.mockResolvedValue({
      id: credentialReferenceId,
      label: 'Grafana administrator',
      vaultMount: 'secret',
      vaultPath: 'grafana-admin-test',
      connectorType: 'grafana_basic_proxy',
      targetUrl: 'https://192.168.56.11:8443/grafana/',
      active: true,
      accountType: 'INTERACTIVE_ADMIN',
    });
    repository.save.mockImplementation((value: Record<string, unknown>) =>
      Promise.resolve(value),
    );

    await expect(
      service.update(
        'grafana-admin-test',
        { name: 'Grafana admin updated', approvalRequired: false },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'user',
            groups: ['admins'],
            canManageSystem: true,
          },
        },
      ),
    ).resolves.toMatchObject({
      name: 'Grafana admin updated',
      approvalRequired: false,
      approvalPolicyLocked: true,
    });
  });

  it('closes every active session when a resource is disabled', async () => {
    repository.findOneBy.mockResolvedValue({
      code: 'grafana',
      name: 'Grafana',
      description: null,
      vaultMount: 'secret',
      vaultPath: 'grafana',
      credentialReferenceId,
      allowedAction: 'open_session',
      connectorType: 'grafana_basic_proxy',
      targetUrl: 'https://192.168.56.11:8443/grafana/',
      sessionTtlSeconds: 300,
      active: true,
      createdAt: new Date('2026-08-01T12:00:00Z'),
      updatedAt: new Date('2026-08-01T12:00:00Z'),
    });
    repository.save.mockImplementation((value: Record<string, unknown>) =>
      Promise.resolve(value),
    );
    accessSessionService.closeResourceSessions.mockResolvedValue(2);

    await expect(
      service.update(
        'grafana',
        { active: false },
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin User',
            role: 'user',
            groups: ['admins'],
            canManageSystem: true,
          },
        },
      ),
    ).resolves.toMatchObject({ code: 'grafana', active: false });

    expect(accessSessionService.closeResourceSessions).toHaveBeenCalledWith(
      'grafana',
    );
  });

  it('closes active sessions when access conditions change', async () => {
    repository.findOneBy.mockResolvedValue({
      code: 'grafana',
      name: 'Grafana',
      description: null,
      credentialReferenceId,
      allowedAction: 'open_session',
      connectorType: 'grafana_basic_proxy',
      targetUrl: 'https://192.168.56.11:8443/grafana/',
      sessionTtlSeconds: 300,
      active: true,
      accessAllowedCidrs: ['192.168.56.0/24'],
      accessTimezone: 'Europe/Moscow',
      accessStartHour: 8,
      accessEndHour: 23,
      accessAllowedWeekdays: ['Monday', 'Tuesday'],
      createdAt: new Date('2026-08-01T12:00:00Z'),
      updatedAt: new Date('2026-08-01T12:00:00Z'),
    });
    repository.save.mockImplementation((value: Record<string, unknown>) =>
      Promise.resolve(value),
    );

    await service.update(
      'grafana',
      {
        accessAllowedCidrs: ['127.0.0.0/8'],
        accessStartHour: 9,
        accessEndHour: 18,
        accessAllowedWeekdays: ['Monday', 'Tuesday', 'Wednesday'],
      },
      {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          role: 'user',
          groups: ['admins'],
          canManageSystem: true,
        },
      },
    );

    expect(accessSessionService.closeResourceSessions).toHaveBeenCalledWith(
      'grafana',
    );
  });
});
