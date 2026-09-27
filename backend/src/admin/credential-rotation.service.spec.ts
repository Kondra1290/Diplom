import {
  BadRequestException,
  ConflictException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { DataSource } from 'typeorm';

import { AccessSessionService } from '../access/access-session.service';
import { DemoResourceConnectorService } from '../access/demo-resource-connector.service';
import { DemoResourceDependencyAdapterService } from '../access/demo-resource-dependency-adapter.service';
import { GrafanaConnectorService } from '../access/grafana-connector.service';
import { PostgresResourceConnectorService } from '../access/postgres-resource-connector.service';
import { AuditService } from '../audit/audit.service';
import { VaultRotationService } from '../integrations/vault-rotation.service';
import { CredentialReference } from '../resources/credential-reference.entity';
import { ManagedAccountDependency } from '../resources/managed-account-dependency.entity';
import { Resource } from '../resources/resource.entity';
import { CredentialRotationJob } from './credential-rotation.entity';
import { CredentialRotationService } from './credential-rotation.service';

describe('CredentialRotationService', () => {
  const resource = {
    id: 1,
    code: 'test-app',
    connectorType: 'demo_cookie_proxy',
    credentialReferenceId: '11111111-1111-4111-8111-111111111111',
    targetUrl: 'https://192.168.56.11:8443/test-app/',
    active: true,
    accountType: 'SERVICE_SIMPLE' as const,
    dependencyMode: 'NONE' as const,
    rotationEnabled: true,
    rotationIntervalSeconds: 86400,
    lastRotationAt: null,
    nextRotationAt: null,
    lastVerifiedAt: null,
    verificationStatus: 'UNKNOWN' as const,
    verificationError: null,
  };
  const reference = {
    id: resource.credentialReferenceId,
    vaultMount: 'secret',
    vaultPath: 'test-app',
    active: true,
  };
  const resourceRepository = {
    find: jest.fn(),
    findBy: jest.fn(),
    findOneBy: jest.fn(),
    save: jest.fn(),
  };
  const referenceRepository = { findOneBy: jest.fn(), save: jest.fn() };
  const dependencyRepository = {
    countBy: jest.fn(),
    find: jest.fn(),
    save: jest.fn(),
  };
  const jobRepository = {
    find: jest.fn(),
    findOne: jest.fn(),
    findOneBy: jest.fn(),
    create: jest.fn((value: object) => value),
    save: jest.fn(),
  };
  const dataSource = {
    getRepository: jest.fn((entity: unknown) => {
      if (entity === Resource) return resourceRepository;
      if (entity === CredentialReference) return referenceRepository;
      if (entity === ManagedAccountDependency) return dependencyRepository;
      if (entity === CredentialRotationJob) return jobRepository;
      throw new Error('Unexpected entity');
    }),
  };
  const vaultRotationService = {
    isConfigured: jest.fn(() => true),
    readCredential: jest.fn(),
    writeCredential: jest.fn(),
    deleteCredential: jest.fn(),
  };
  const accessSessionService = { closeResourceSessions: jest.fn() };
  const configService = {
    get: jest.fn((name: string, fallback?: string) => fallback),
  };
  const demoConnector = {
    rotateCredential: jest.fn(),
    verifyCredential: jest.fn(),
  };
  const grafanaConnector = {
    rotateCredential: jest.fn(),
    verifyCredential: jest.fn(),
  };
  const postgresConnector = {
    rotateCredential: jest.fn(),
    verifyCredential: jest.fn(),
  };
  const demoDependencyAdapter = {
    supports: jest.fn(() => true),
    rotateCredential: jest.fn(),
    verifyCredential: jest.fn(),
  };
  const auditService = { record: jest.fn() };
  let capturedVaultWrite:
    | { mount: string; path: string; username: string; version: number }
    | undefined;
  let service: CredentialRotationService;

  beforeEach(async () => {
    jest.clearAllMocks();
    capturedVaultWrite = undefined;
    resourceRepository.findOneBy.mockResolvedValue({ ...resource });
    resourceRepository.findBy.mockResolvedValue([{ ...resource }]);
    resourceRepository.save.mockImplementation((value) =>
      Promise.resolve(value),
    );
    referenceRepository.findOneBy.mockResolvedValue({ ...reference });
    referenceRepository.save.mockImplementation((value) =>
      Promise.resolve(value),
    );
    dependencyRepository.countBy.mockResolvedValue(0);
    dependencyRepository.find.mockResolvedValue([]);
    dependencyRepository.save.mockImplementation((value) =>
      Promise.resolve(value),
    );
    jobRepository.findOneBy.mockResolvedValue(null);
    jobRepository.findOne.mockResolvedValue(null);
    jobRepository.find.mockResolvedValue([]);
    jobRepository.save.mockImplementation((value) => Promise.resolve(value));
    vaultRotationService.readCredential.mockResolvedValue({
      secret: { username: 'demo-test', password: 'StartPass123!' },
      version: 3,
    });
    vaultRotationService.writeCredential.mockImplementation(
      (
        mount: string,
        path: string,
        secret: { username: string },
        version: number,
      ) => {
        capturedVaultWrite = {
          mount,
          path,
          username: secret.username,
          version,
        };
        return Promise.resolve(4);
      },
    );
    vaultRotationService.deleteCredential.mockResolvedValue(undefined);
    accessSessionService.closeResourceSessions.mockResolvedValue(2);
    demoConnector.rotateCredential.mockResolvedValue(undefined);
    auditService.record.mockResolvedValue(undefined);
    demoConnector.verifyCredential.mockResolvedValue(undefined);
    grafanaConnector.rotateCredential.mockResolvedValue(undefined);
    grafanaConnector.verifyCredential.mockResolvedValue(undefined);
    postgresConnector.rotateCredential.mockResolvedValue(undefined);
    postgresConnector.verifyCredential.mockResolvedValue(undefined);
    demoDependencyAdapter.rotateCredential.mockResolvedValue(undefined);
    demoDependencyAdapter.verifyCredential.mockResolvedValue(undefined);

    const module = await Test.createTestingModule({
      providers: [
        CredentialRotationService,
        { provide: ConfigService, useValue: configService },
        { provide: DataSource, useValue: dataSource },
        { provide: VaultRotationService, useValue: vaultRotationService },
        { provide: AccessSessionService, useValue: accessSessionService },
        { provide: DemoResourceConnectorService, useValue: demoConnector },
        {
          provide: GrafanaConnectorService,
          useValue: grafanaConnector,
        },
        {
          provide: PostgresResourceConnectorService,
          useValue: postgresConnector,
        },
        {
          provide: DemoResourceDependencyAdapterService,
          useValue: demoDependencyAdapter,
        },
        { provide: AuditService, useValue: auditService },
      ],
    }).compile();

    service = module.get(CredentialRotationService);
  });

  it('rotates the target, updates Vault with CAS and restores availability', async () => {
    const result = await service.rotate('test-app', {
      actor: {
        username: 'admin1',
        displayName: 'Admin User',
        role: 'user',
        groups: ['admins'],
        canManageSystem: true,
      },
      ipAddress: '127.0.0.1',
    });

    expect(result.status).toBe('SUCCEEDED');
    expect(demoConnector.rotateCredential).toHaveBeenCalledTimes(1);
    expect(capturedVaultWrite).toEqual({
      mount: 'secret',
      path: 'test-app',
      username: 'demo-test',
      version: 3,
    });
    expect(accessSessionService.closeResourceSessions).toHaveBeenCalledWith(
      'test-app',
    );
    expect(resourceRepository.save).toHaveBeenLastCalledWith(
      expect.objectContaining({ active: true }),
    );
    expect(vaultRotationService.deleteCredential).toHaveBeenCalledWith(
      'secret',
      expect.stringMatching(/^rotation-pending\//),
    );
  });

  it('verifies the exact PostgreSQL credential reference path', async () => {
    const postgresResource = {
      ...resource,
      code: 'postgres-demo',
      connectorType: 'postgres_broker',
      credentialReferenceId: '22222222-2222-4222-8222-222222222222',
      targetUrl: 'postgresql://192.168.56.11:5433/protected_resource_demo',
    };
    const postgresReference = {
      ...reference,
      id: postgresResource.credentialReferenceId,
      vaultPath: 'postgres-demo/ivanov',
      verificationStatus: 'UNKNOWN',
      verificationError: null,
      lastVerifiedAt: null,
    };
    resourceRepository.findBy.mockResolvedValue([postgresResource]);
    referenceRepository.findOneBy.mockResolvedValue(postgresReference);

    await expect(
      service.verifyManagedAccount(postgresReference.id, {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          role: 'user',
          groups: ['admins'],
          canManageSystem: true,
        },
      }),
    ).resolves.toMatchObject({
      id: postgresReference.id,
      verificationStatus: 'OK',
      affectedResources: ['postgres-demo'],
    });

    expect(vaultRotationService.readCredential).toHaveBeenCalledTimes(1);
    expect(vaultRotationService.readCredential).toHaveBeenCalledWith(
      'secret',
      'postgres-demo/ivanov',
    );
    expect(postgresConnector.verifyCredential).toHaveBeenCalledTimes(1);
  });

  it('rolls the target back when the Vault update fails', async () => {
    vaultRotationService.writeCredential
      .mockResolvedValueOnce(1)
      .mockRejectedValueOnce(new Error('Vault unavailable'));

    await expect(
      service.rotate('test-app', {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          role: 'user',
          groups: ['admins'],
          canManageSystem: true,
        },
      }),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);

    expect(demoConnector.rotateCredential).toHaveBeenCalledTimes(2);
    expect(jobRepository.save).toHaveBeenLastCalledWith(
      expect.objectContaining({ status: 'FAILED' }),
    );
    expect(resourceRepository.save).toHaveBeenLastCalledWith(
      expect.objectContaining({ active: true }),
    );
  });

  it('updates, verifies and rolls back a registered dependency with the target', async () => {
    const dependency = {
      id: '55555555-5555-4555-8555-555555555555',
      credentialReferenceId: reference.id,
      dependencyType: 'demo_resource_password_consumer',
      target: 'https://192.168.56.11:8443/dependencies/test-app-consumer/',
      enabled: true,
      lastVerifiedAt: null,
      verificationStatus: 'UNKNOWN',
      verificationError: null,
    };
    referenceRepository.findOneBy.mockResolvedValue({
      ...reference,
      accountType: 'SERVICE_DEPENDENT',
      dependencyMode: 'REGISTERED',
    });
    dependencyRepository.find.mockResolvedValue([dependency]);
    vaultRotationService.writeCredential
      .mockResolvedValueOnce(1)
      .mockRejectedValueOnce(new Error('Vault unavailable'));

    await expect(
      service.rotate('test-app', {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          role: 'user',
          groups: ['admins'],
          canManageSystem: true,
        },
      }),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);

    expect(demoDependencyAdapter.rotateCredential).toHaveBeenCalledTimes(2);
    expect(demoDependencyAdapter.verifyCredential).toHaveBeenCalledTimes(2);
    expect(dependencyRepository.save).toHaveBeenCalledWith(
      expect.objectContaining({ verificationStatus: 'OK' }),
    );
    expect(jobRepository.save).toHaveBeenLastCalledWith(
      expect.objectContaining({ status: 'FAILED' }),
    );
  });

  it('recovers a crash after the target accepted the staged credential', async () => {
    const recoveryJob = {
      id: '22222222-2222-4222-8222-222222222222',
      resourceId: resource.id,
      resourceCode: resource.code,
      credentialReferenceId: resource.credentialReferenceId,
      actorUsername: 'system',
      status: 'RECOVERY_REQUIRED',
      resourceWasActive: true,
      startedAt: new Date(),
      completedAt: new Date(),
      lastRecoveryAttemptAt: null,
      recoveryAttempts: 0,
      recoveryContext: [
        {
          targetPath: 'test-app',
          stagedPath: 'rotation-pending/22222222-2222-4222-8222-222222222222/0',
          previousVersion: 3,
        },
      ],
    };
    jobRepository.find
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([recoveryJob]);
    vaultRotationService.readCredential
      .mockResolvedValueOnce({
        secret: { username: 'demo-test', password: 'old-password' },
        version: 3,
      })
      .mockResolvedValueOnce({
        secret: { username: 'demo-test', password: 'new-password' },
        version: 1,
      });
    demoConnector.verifyCredential
      .mockRejectedValueOnce(new Error('old credential rejected'))
      .mockResolvedValueOnce(undefined);

    await service.onModuleInit();

    expect(capturedVaultWrite).toEqual({
      mount: 'secret',
      path: 'test-app',
      username: 'demo-test',
      version: 3,
    });
    expect(recoveryJob.status).toBe('RECOVERED');
    expect(recoveryJob.recoveryContext).toBeNull();
    expect(resourceRepository.save).toHaveBeenCalledWith(
      expect.objectContaining({ active: true }),
    );
  });

  it('requires explicit confirmation for a privileged profile', async () => {
    resourceRepository.findOneBy.mockResolvedValue({
      ...resource,
      code: 'grafana-admin-test',
      connectorType: 'grafana_basic_proxy',
    });

    await expect(
      service.rotate('grafana-admin-test', {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          role: 'user',
          groups: ['admins'],
          canManageSystem: true,
        },
      }),
    ).rejects.toBeInstanceOf(BadRequestException);

    expect(vaultRotationService.readCredential).not.toHaveBeenCalled();
  });

  it('blocks a second resource that uses the same managed account', async () => {
    jobRepository.findOne.mockResolvedValue({
      id: '33333333-3333-4333-8333-333333333333',
      credentialReferenceId: resource.credentialReferenceId,
      status: 'RUNNING',
    });

    await expect(
      service.rotate('test-app', {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          role: 'user',
          groups: ['admins'],
          canManageSystem: true,
        },
      }),
    ).rejects.toBeInstanceOf(ConflictException);

    expect(vaultRotationService.readCredential).not.toHaveBeenCalled();
  });

  it('allows an administrator to retry a failed reconciliation safely', async () => {
    const recoveryJob = {
      id: '44444444-4444-4444-8444-444444444444',
      resourceId: resource.id,
      resourceCode: resource.code,
      credentialReferenceId: resource.credentialReferenceId,
      actorUsername: 'system',
      status: 'MANUAL_RECOVERY_REQUIRED',
      phase: 'OUT_OF_SYNC',
      resourceWasActive: true,
      startedAt: new Date(),
      completedAt: new Date(),
      lastRecoveryAttemptAt: null,
      recoveryAttempts: 3,
      recoveryContext: [],
    };
    jobRepository.findOneBy.mockResolvedValue(recoveryJob);
    resourceRepository.findOneBy.mockResolvedValue({ ...resource });
    referenceRepository.findOneBy.mockResolvedValue({ ...reference });

    const result = await service.retryRecovery(recoveryJob.id, {
      actor: {
        username: 'admin1',
        displayName: 'Admin User',
        role: 'user',
        groups: ['admins'],
        canManageSystem: true,
      },
      ipAddress: '127.0.0.1',
    });

    expect(result.status).toBe('RECOVERED');
    expect(recoveryJob.status).toBe('RECOVERED');
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        actorUsername: 'admin1',
        eventTypeCode: 'CREDENTIAL_ROTATION_RECOVERED',
      }),
    );
  });

  it('rotates the exact Vault path for a confirmed PostgreSQL superuser profile', async () => {
    const privilegedResource = {
      ...resource,
      code: 'postgres-superuser-test',
      connectorType: 'postgres_broker',
      targetUrl: 'postgresql://127.0.0.1:5432/protected_resource_demo/',
    };
    const privilegedReference = {
      ...reference,
      vaultPath: 'resources/efc0b987-d737-470c-82c0-0252509194bd',
    };
    resourceRepository.findOneBy.mockResolvedValue(privilegedResource);
    referenceRepository.findOneBy.mockResolvedValue(privilegedReference);
    vaultRotationService.readCredential.mockResolvedValue({
      secret: { username: 'postgres', password: 'maintenance-password' },
      version: 2,
    });

    const result = await service.rotate('postgres-superuser-test', {
      actor: {
        username: 'admin1',
        displayName: 'Admin User',
        role: 'user',
        groups: ['admins'],
        canManageSystem: true,
      },
      confirmPrivileged: true,
    });

    expect(result).toMatchObject({
      status: 'SUCCEEDED',
      supported: true,
      automatic: false,
    });
    expect(vaultRotationService.readCredential).toHaveBeenCalledWith(
      'secret',
      privilegedReference.vaultPath,
    );
    expect(postgresConnector.rotateCredential).toHaveBeenCalledTimes(1);
  });
});
