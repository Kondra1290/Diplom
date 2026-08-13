import { ConflictException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { AccessSessionService } from '../access/access-session.service';
import { CredentialReference } from '../resources/credential-reference.entity';
import { ResourceAdministrationService } from './resource-administration.service';
import { CredentialRotationJob } from './credential-rotation.entity';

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
  const entityManager = {
    getRepository: jest.fn((entity: unknown) =>
      entity === CredentialReference
        ? credentialRepository
        : entity === CredentialRotationJob
          ? rotationRepository
          : repository,
    ),
  };
  const dataSource = {
    getRepository: jest.fn((entity: unknown) =>
      entity === CredentialReference
        ? credentialRepository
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
  let service: ResourceAdministrationService;

  beforeEach(async () => {
    jest.clearAllMocks();
    accessSessionService.closeResourceSessions.mockResolvedValue(0);
    rotationRepository.findOneBy.mockResolvedValue(null);
    credentialRepository.findOneBy.mockResolvedValue({
      id: credentialReferenceId,
      label: 'Reports account',
      vaultMount: 'secret',
      vaultPath: 'resources/reports',
      active: true,
    });

    const module = await Test.createTestingModule({
      providers: [
        ResourceAdministrationService,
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
          provide: ConfigService,
          useValue: {
            get: jest.fn().mockReturnValue('192.168.56.11:8443'),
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

  it('lists only opaque credential identifiers and labels', async () => {
    credentialRepository.find.mockResolvedValue([
      {
        id: credentialReferenceId,
        label: 'Reports account',
        vaultMount: 'secret',
        vaultPath: 'resources/private-path',
        active: true,
      },
    ]);

    await expect(service.listCredentialReferences()).resolves.toEqual([
      { id: credentialReferenceId, label: 'Reports account' },
    ]);
  });

  it('rejects a duplicate resource code', async () => {
    repository.findOneBy.mockResolvedValue({ code: 'reports' });

    await expect(
      service.create(
        {
          code: 'reports',
          name: 'Reports',
          credentialReferenceId,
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
});
