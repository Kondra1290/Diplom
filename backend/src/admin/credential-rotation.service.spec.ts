import { ServiceUnavailableException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { DataSource } from 'typeorm';

import { AccessSessionService } from '../access/access-session.service';
import { DemoResourceConnectorService } from '../access/demo-resource-connector.service';
import { GrafanaConnectorService } from '../access/grafana-connector.service';
import { PostgresResourceConnectorService } from '../access/postgres-resource-connector.service';
import { AuditService } from '../audit/audit.service';
import { VaultRotationService } from '../integrations/vault-rotation.service';
import { CredentialReference } from '../resources/credential-reference.entity';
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
  };
  const reference = {
    id: resource.credentialReferenceId,
    vaultMount: 'secret',
    vaultPath: 'test-app',
    active: true,
  };
  const resourceRepository = {
    find: jest.fn(),
    findOneBy: jest.fn(),
    save: jest.fn(),
  };
  const referenceRepository = { findOneBy: jest.fn() };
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
      if (entity === CredentialRotationJob) return jobRepository;
      throw new Error('Unexpected entity');
    }),
  };
  const vaultRotationService = {
    isConfigured: jest.fn(() => true),
    readCredential: jest.fn(),
    writeCredential: jest.fn(),
  };
  const accessSessionService = { closeResourceSessions: jest.fn() };
  const demoConnector = { rotateCredential: jest.fn() };
  const auditService = { record: jest.fn() };
  let capturedVaultWrite:
    | { mount: string; path: string; username: string; version: number }
    | undefined;
  let service: CredentialRotationService;

  beforeEach(async () => {
    jest.clearAllMocks();
    capturedVaultWrite = undefined;
    resourceRepository.findOneBy.mockResolvedValue({ ...resource });
    resourceRepository.save.mockImplementation((value) =>
      Promise.resolve(value),
    );
    referenceRepository.findOneBy.mockResolvedValue({ ...reference });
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
    accessSessionService.closeResourceSessions.mockResolvedValue(2);
    demoConnector.rotateCredential.mockResolvedValue(undefined);
    auditService.record.mockResolvedValue(undefined);

    const module = await Test.createTestingModule({
      providers: [
        CredentialRotationService,
        { provide: DataSource, useValue: dataSource },
        { provide: VaultRotationService, useValue: vaultRotationService },
        { provide: AccessSessionService, useValue: accessSessionService },
        { provide: DemoResourceConnectorService, useValue: demoConnector },
        {
          provide: GrafanaConnectorService,
          useValue: { rotateCredential: jest.fn() },
        },
        {
          provide: PostgresResourceConnectorService,
          useValue: { rotateCredential: jest.fn() },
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
  });

  it('rolls the target back when the Vault update fails', async () => {
    vaultRotationService.writeCredential.mockRejectedValue(
      new Error('Vault unavailable'),
    );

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
});
