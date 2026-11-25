import { BadRequestException, ForbiddenException } from '@nestjs/common';

import { ResourceService } from './resource.service';

describe('ResourceService personal credentials', () => {
  const resourceRepository = {
    findBy: jest.fn(),
    findOneBy: jest.fn(),
  };
  const credentialReferenceRepository = {
    findBy: jest.fn(),
    findOneBy: jest.fn(),
  };
  const userAccessPolicyRepository = {
    find: jest.fn(),
    findBy: jest.fn(),
    findOneBy: jest.fn(),
    create: jest.fn((value: object) => value),
    save: jest.fn(),
    delete: jest.fn(),
    manager: {
      transaction: jest.fn(),
    },
  };
  const resourceHealthRepository = {
    find: jest.fn(),
  };
  const configService = {
    get: jest.fn(),
  };

  const service = new ResourceService(
    resourceRepository as never,
    credentialReferenceRepository as never,
    userAccessPolicyRepository as never,
    resourceHealthRepository as never,
    configService as never,
  );

  beforeEach(() => {
    jest.clearAllMocks();
    userAccessPolicyRepository.manager.transaction.mockImplementation(
      (operation: (manager: { getRepository: () => unknown }) => unknown) =>
        operation({ getRepository: () => userAccessPolicyRepository }),
    );
    userAccessPolicyRepository.find.mockResolvedValue([]);
    userAccessPolicyRepository.findBy.mockResolvedValue([]);
    userAccessPolicyRepository.save.mockImplementation((value: unknown) =>
      Promise.resolve(value),
    );
    userAccessPolicyRepository.delete.mockResolvedValue({ affected: 0 });
    resourceRepository.findOneBy.mockResolvedValue({
      code: 'postgres-demo',
      connectorType: 'postgres_broker',
      targetUrl: 'postgresql://127.0.0.1:5433/protected_resource_demo',
    });
  });

  it('returns the PostgreSQL credential owned by the requesting user', async () => {
    userAccessPolicyRepository.findOneBy.mockResolvedValue({
      username: 'petrov',
      resourceCode: 'postgres-demo',
      credentialReferenceId: 'petrov-reference',
    });
    credentialReferenceRepository.findOneBy.mockResolvedValue({
      id: 'petrov-reference',
      ownerUsername: 'petrov',
      connectorType: 'postgres_broker',
      targetUrl: 'postgresql://127.0.0.1:5433/protected_resource_demo',
      active: true,
    });

    await expect(
      service.findUserCredentialReference('Petrov', 'postgres-demo'),
    ).resolves.toMatchObject({ id: 'petrov-reference' });
  });

  it("rejects another user's PostgreSQL credential at access time", async () => {
    userAccessPolicyRepository.findOneBy.mockResolvedValue({
      username: 'petrov',
      resourceCode: 'postgres-demo',
      credentialReferenceId: 'ivanov-reference',
    });
    credentialReferenceRepository.findOneBy.mockResolvedValue({
      id: 'ivanov-reference',
      ownerUsername: 'ivanov',
      connectorType: 'postgres_broker',
      targetUrl: 'postgresql://127.0.0.1:5433/protected_resource_demo',
      active: true,
    });

    await expect(
      service.findUserCredentialReference('petrov', 'postgres-demo'),
    ).rejects.toThrow(ForbiddenException);
  });

  it('requires a personal credential for every PostgreSQL resource code', async () => {
    resourceRepository.findOneBy.mockResolvedValue({
      code: 'corporate-postgres',
      connectorType: 'postgres_broker',
      targetUrl: 'postgresql://127.0.0.1:5433/protected_resource_demo',
    });
    userAccessPolicyRepository.findOneBy.mockResolvedValue({
      username: 'petrov',
      resourceCode: 'corporate-postgres',
      credentialReferenceId: null,
    });

    await expect(
      service.findUserCredentialReference('petrov', 'corporate-postgres'),
    ).rejects.toThrow(ForbiddenException);
  });

  it("rejects another user's PostgreSQL credential during assignment", async () => {
    resourceRepository.findBy.mockResolvedValue([
      {
        code: 'postgres-demo',
        connectorType: 'postgres_broker',
        targetUrl: 'postgresql://127.0.0.1:5433/protected_resource_demo',
        credentialReferenceId: 'ivanov-reference',
      },
    ]);
    credentialReferenceRepository.findBy.mockResolvedValue([
      {
        id: 'ivanov-reference',
        ownerUsername: 'ivanov',
        connectorType: 'postgres_broker',
        targetUrl: 'postgresql://127.0.0.1:5433/protected_resource_demo',
        active: true,
      },
    ]);

    await expect(
      service.replaceUserAccessPolicies(
        'petrov',
        [
          {
            resourceCode: 'postgres-demo',
            credentialReferenceId: 'ivanov-reference',
          },
        ],
        [
          {
            code: 'postgres-demo',
            connectorType: 'postgres_broker',
            targetUrl: 'postgresql://127.0.0.1:5433/protected_resource_demo',
            credentialReferenceId: 'ivanov-reference',
          } as never,
        ],
      ),
    ).rejects.toThrow(BadRequestException);
    expect(userAccessPolicyRepository.save).not.toHaveBeenCalled();
  });

  it('requires a personal SSH credential owned by the requesting user', async () => {
    resourceRepository.findOneBy.mockResolvedValue({
      code: 'linux-server',
      connectorType: 'ssh_broker',
      targetUrl: 'ssh://192.168.56.11:22/',
    });
    userAccessPolicyRepository.findOneBy.mockResolvedValue({
      username: 'petrov',
      resourceCode: 'linux-server',
      credentialReferenceId: 'ivanov-ssh-reference',
    });
    credentialReferenceRepository.findOneBy.mockResolvedValue({
      id: 'ivanov-ssh-reference',
      ownerUsername: 'ivanov',
      connectorType: 'ssh_broker',
      targetUrl: 'ssh://192.168.56.11:22/',
      active: true,
    });

    await expect(
      service.findUserCredentialReference('petrov', 'linux-server'),
    ).rejects.toThrow(ForbiddenException);
  });

  it('accepts an owner-bound credential for a critical SSH resource', async () => {
    credentialReferenceRepository.findBy.mockResolvedValue([
      {
        id: 'petrov-ssh-reference',
        ownerUsername: 'petrov',
        connectorType: 'ssh_broker',
        targetUrl: 'ssh://192.168.56.11:22/',
        accountType: 'SERVICE_SIMPLE',
        active: true,
      },
    ]);

    await expect(
      service.replaceUserAccessPolicies(
        'petrov',
        [
          {
            resourceCode: 'ssh_broker',
            credentialReferenceId: 'petrov-ssh-reference',
          },
        ],
        [
          {
            code: 'ssh_broker',
            connectorType: 'ssh_broker',
            targetUrl: 'ssh://192.168.56.11:22/',
            credentialReferenceId: 'shared-ssh-reference',
            criticalResource: true,
          } as never,
        ],
      ),
    ).resolves.toBeInstanceOf(Map);
  });
});
