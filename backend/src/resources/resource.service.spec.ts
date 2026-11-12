import { BadRequestException, ForbiddenException } from '@nestjs/common';

import { ResourceService } from './resource.service';

describe('ResourceService personal PostgreSQL credentials', () => {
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
    findOneBy: jest.fn(),
    create: jest.fn((value: object) => value),
    save: jest.fn(),
    delete: jest.fn(),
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
    resourceRepository.findOneBy.mockResolvedValue({
      code: 'postgres-demo',
      connectorType: 'postgres_broker',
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
});
