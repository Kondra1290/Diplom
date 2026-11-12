import { ConflictException, ForbiddenException } from '@nestjs/common';

import { AccessApprovalApproverController } from './access-approval-approver.controller';
import { AccessApprovalService } from './access-approval.service';

describe('access approval separation of duties', () => {
  const approval = {
    id: '00000000-0000-4000-8000-000000000001',
    requesterUsername: 'petrov',
    resourceCode: 'grafana',
    status: 'PENDING',
    expiresAt: new Date(Date.now() + 60_000),
  };

  it('rejects a system administrator at the approver decision endpoint', async () => {
    const approvals = { decide: jest.fn(), listForAdministrator: jest.fn() };
    const ldap = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'admin1',
        displayName: 'Admin User',
        groups: ['admins', 'access-approvers'],
        role: 'user',
        canManageSystem: true,
        canApproveAccess: true,
      }),
    };
    const controller = new AccessApprovalApproverController(
      approvals as never,
      ldap as never,
    );

    await expect(
      controller.approve('admin1', '127.0.0.1', approval.id, {}),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(approvals.decide).not.toHaveBeenCalled();
  });

  it('rejects self-approval even for a dedicated approver', async () => {
    const repository = {
      find: jest.fn().mockResolvedValue([]),
      findOneBy: jest.fn().mockResolvedValue({
        ...approval,
        correlationId: '00000000-0000-4000-8000-000000000002',
      }),
    };
    const service = new AccessApprovalService(
      repository as never,
      {} as never,
      {} as never,
    );

    await expect(
      service.decide(approval.id, 'APPROVED', {
        username: 'petrov',
        displayName: 'Petr Petrov',
        groups: ['access-approvers'],
        role: 'user',
        canManageSystem: false,
        canApproveAccess: true,
      }),
    ).rejects.toBeInstanceOf(ForbiddenException);
  });

  it('returns a conflict when a consumed approval is reused', async () => {
    const repository = {
      findOneBy: jest.fn().mockResolvedValue({
        ...approval,
        requesterUsername: 'petrov',
        resourceCode: 'grafana',
        status: 'CONSUMED',
      }),
    };
    const dataSource = { transaction: jest.fn() };
    const service = new AccessApprovalService(
      repository as never,
      dataSource as never,
      {} as never,
    );

    await expect(
      service.consume(approval.id, 'petrov', 'grafana'),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(dataSource.transaction).not.toHaveBeenCalled();
  });
});
