import { ConflictException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { ResourceAdministrationService } from './resource-administration.service';

describe('ResourceAdministrationService', () => {
  const repository = {
    find: jest.fn(),
    findOneBy: jest.fn(),
    create: jest.fn(),
    save: jest.fn(),
  };
  const entityManager = {
    getRepository: jest.fn(() => repository),
  };
  const dataSource = {
    getRepository: jest.fn(() => repository),
    transaction: jest.fn(
      (operation: (manager: typeof entityManager) => unknown) =>
        operation(entityManager),
    ),
  };
  const auditService = {
    record: jest.fn(),
  };
  let service: ResourceAdministrationService;

  beforeEach(async () => {
    jest.clearAllMocks();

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

    await expect(
      service.create(
        {
          code: 'reports',
          name: 'Reports',
          vaultMount: 'secret',
          vaultPath: 'reports',
          targetUrl: 'https://192.168.56.11:8443/reports/',
        },
        {
          actor: {
            username: 'ivanov',
            displayName: 'Ivan Ivanov',
            role: 'admin',
            groups: ['password-manager-admins'],
          },
          ipAddress: '127.0.0.1',
        },
      ),
    ).resolves.toMatchObject({
      code: 'reports',
      vaultPath: 'reports',
      active: true,
    });
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'RESOURCE_CREATED',
        actorUsername: 'ivanov',
        objectName: 'reports',
      }),
      entityManager,
    );
  });

  it('rejects a duplicate resource code', async () => {
    repository.findOneBy.mockResolvedValue({ code: 'reports' });

    await expect(
      service.create(
        {
          code: 'reports',
          name: 'Reports',
          vaultMount: 'secret',
          vaultPath: 'reports',
          targetUrl: 'https://192.168.56.11:8443/reports/',
        },
        {
          actor: {
            username: 'ivanov',
            displayName: 'Ivan Ivanov',
            role: 'admin',
            groups: ['password-manager-admins'],
          },
        },
      ),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(repository.save).not.toHaveBeenCalled();
    expect(auditService.record).not.toHaveBeenCalled();
  });
});
