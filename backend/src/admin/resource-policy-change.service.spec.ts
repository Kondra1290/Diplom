import { ConflictException, ForbiddenException } from '@nestjs/common';
import { DataSource } from 'typeorm';

import { AccessSessionService } from '../access/access-session.service';
import { AuditService } from '../audit/audit.service';
import { Resource } from '../resources/resource.entity';
import { ResourcePolicyChange } from './resource-policy-change.entity';
import { ResourcePolicyChangeService } from './resource-policy-change.service';

describe('ResourcePolicyChangeService critical resource policy', () => {
  const resourceRepository = {
    findOneBy: jest.fn(),
    update: jest.fn(),
  };
  const changeRepository = {
    findOneBy: jest.fn(),
    existsBy: jest.fn(),
    create: jest.fn((value: object) => value),
    save: jest.fn(),
  };
  const manager = {
    getRepository: jest.fn((entity: unknown) =>
      entity === Resource ? resourceRepository : changeRepository,
    ),
  };
  const dataSource = {
    transaction: jest.fn(
      (operation: (transactionManager: typeof manager) => unknown) =>
        operation(manager),
    ),
  };
  const auditService = { record: jest.fn() };
  const accessSessionService = { closeResourceSessions: jest.fn() };
  const actor = {
    username: 'admin1',
    displayName: 'Administrator',
    groups: ['admins'],
    role: 'admin',
  };
  let service: ResourcePolicyChangeService;

  beforeEach(() => {
    jest.clearAllMocks();
    service = new ResourcePolicyChangeService(
      dataSource as unknown as DataSource,
      auditService as unknown as AuditService,
      accessSessionService as unknown as AccessSessionService,
    );
  });

  it('does not create a request that disables approval for a critical resource', async () => {
    resourceRepository.findOneBy.mockResolvedValue({
      code: 'critical-system',
      criticalResource: true,
      approvalRequired: true,
    });

    await expect(
      service.request('critical-system', false, 'test justification', {
        actor,
      }),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(changeRepository.save).not.toHaveBeenCalled();
  });

  it('does not approve a legacy request that disables approval for a critical resource', async () => {
    changeRepository.findOneBy.mockResolvedValue({
      id: '11111111-1111-4111-8111-111111111111',
      resourceCode: 'critical-system',
      requestedApprovalRequired: false,
      requestedBy: 'requester',
      status: 'PENDING',
    } satisfies Partial<ResourcePolicyChange>);
    resourceRepository.findOneBy.mockResolvedValue({
      code: 'critical-system',
      criticalResource: true,
      approvalRequired: true,
    });

    await expect(
      service.decide(
        '11111111-1111-4111-8111-111111111111',
        'APPROVED',
        undefined,
        { actor },
      ),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(resourceRepository.update).not.toHaveBeenCalled();
  });
});
