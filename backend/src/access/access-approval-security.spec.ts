import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
} from '@nestjs/common';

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

  it('rejects HTML-like justification before it is persisted', async () => {
    const repository = { save: jest.fn() };
    const service = new AccessApprovalService(
      repository as never,
      {} as never,
      {} as never,
    );

    await expect(
      service.create(
        '00000000-0000-4000-8000-000000000002',
        {
          username: 'petrov',
          displayName: 'Petr Petrov',
          groups: ['employees'],
          role: 'user',
          canManageSystem: false,
          canApproveAccess: false,
        },
        { code: 'grafana' } as never,
        '<scrIpt>alert(1);</scRipt>',
      ),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(repository.save).not.toHaveBeenCalled();
  });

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
      find: jest.fn().mockResolvedValue([]),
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
      service.reserve(approval.id, 'petrov', 'grafana'),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(dataSource.transaction).not.toHaveBeenCalled();
  });

  it('reserves an approved permission without consuming it', async () => {
    const approved = {
      ...approval,
      correlationId: '00000000-0000-4000-8000-000000000002',
      status: 'APPROVED',
      expiresAt: new Date(Date.now() + 60_000),
      decidedAt: new Date(),
    };
    const approvals = {
      update: jest.fn().mockResolvedValue({ affected: 1 }),
    };
    const repository = {
      find: jest.fn().mockResolvedValue([]),
      findOneBy: jest.fn().mockResolvedValue(approved),
    };
    const audit = { record: jest.fn() };
    const manager = { getRepository: jest.fn(() => approvals) };
    const dataSource = {
      transaction: jest.fn(
        async (
          callback: (value: typeof manager) => Promise<unknown>,
        ): Promise<unknown> => await callback(manager),
      ),
    };
    const service = new AccessApprovalService(
      repository as never,
      dataSource as never,
      audit as never,
    );

    const reservation = await service.reserve(approval.id, 'petrov', 'grafana');

    expect(reservation.approvalId).toBe(approval.id);
    expect(typeof reservation.reservationId).toBe('string');
    expect(reservation.expiresAt).toBeInstanceOf(Date);
    expect(approvals.update).toHaveBeenCalledWith(
      { id: approval.id, status: 'APPROVED' },
      expect.objectContaining({
        status: 'RESERVED',
        reservationId: reservation.reservationId,
      }),
    );
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({ eventTypeCode: 'ACCESS_APPROVAL_RESERVED' }),
      expect.any(Object),
    );
  });

  it('returns a reserved permission to approved after a technical failure', async () => {
    const reservationId = '00000000-0000-4000-8000-000000000003';
    const reserved = {
      ...approval,
      correlationId: '00000000-0000-4000-8000-000000000002',
      status: 'RESERVED',
      reservationId,
      expiresAt: new Date(Date.now() + 60_000),
      decidedAt: new Date(),
    };
    const approvals = {
      update: jest.fn().mockResolvedValue({ affected: 1 }),
    };
    const repository = { findOneBy: jest.fn().mockResolvedValue(reserved) };
    const audit = { record: jest.fn() };
    const manager = { getRepository: jest.fn(() => approvals) };
    const dataSource = {
      transaction: jest.fn(
        async (
          callback: (value: typeof manager) => Promise<unknown>,
        ): Promise<unknown> => await callback(manager),
      ),
    };
    const service = new AccessApprovalService(
      repository as never,
      dataSource as never,
      audit as never,
    );

    await expect(
      service.release(
        {
          approvalId: approval.id,
          reservationId,
          expiresAt: new Date(Date.now() + 60_000),
        },
        'petrov',
        'grafana',
      ),
    ).resolves.toBe(true);
    expect(approvals.update).toHaveBeenCalledWith(
      { id: approval.id, status: 'RESERVED', reservationId },
      expect.objectContaining({
        status: 'APPROVED',
        reservationId: null,
      }),
    );
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({ eventTypeCode: 'ACCESS_APPROVAL_RELEASED' }),
      expect.any(Object),
    );
  });

  it('consumes only the matching live reservation', async () => {
    const reservationId = '00000000-0000-4000-8000-000000000004';
    const reserved = {
      ...approval,
      correlationId: '00000000-0000-4000-8000-000000000002',
      status: 'RESERVED',
      reservationId,
      expiresAt: new Date(Date.now() + 60_000),
      reservationExpiresAt: new Date(Date.now() + 30_000),
    };
    const approvals = {
      update: jest.fn().mockResolvedValue({ affected: 1 }),
    };
    const requests = {
      update: jest.fn().mockResolvedValue({ affected: 1 }),
    };
    const manager = {
      getRepository: jest
        .fn()
        .mockReturnValueOnce(approvals)
        .mockReturnValueOnce(requests),
    };
    const repository = { findOneBy: jest.fn().mockResolvedValue(reserved) };
    const audit = { record: jest.fn() };
    const dataSource = {
      transaction: jest.fn(
        async (
          callback: (value: typeof manager) => Promise<unknown>,
        ): Promise<unknown> => await callback(manager),
      ),
    };
    const service = new AccessApprovalService(
      repository as never,
      dataSource as never,
      audit as never,
    );
    const reservation = {
      approvalId: approval.id,
      reservationId,
      expiresAt: reserved.reservationExpiresAt,
    };

    await service.commit(reservation, 'petrov', 'grafana');

    expect(approvals.update).toHaveBeenCalledWith(
      expect.objectContaining({
        id: approval.id,
        status: 'RESERVED',
        reservationId,
      }),
      expect.objectContaining({
        status: 'CONSUMED',
        reservationId: null,
      }),
    );
    expect(requests.update).toHaveBeenCalledWith(
      {
        correlationId: reserved.correlationId,
        status: 'AWAITING_APPROVAL',
      },
      expect.objectContaining({ status: 'CLOSED' }),
    );
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({ eventTypeCode: 'ACCESS_APPROVAL_CONSUMED' }),
      manager,
    );
  });

  it('automatically releases an abandoned reservation', async () => {
    const reservationId = '00000000-0000-4000-8000-000000000005';
    const staleReservation = {
      ...approval,
      correlationId: '00000000-0000-4000-8000-000000000002',
      status: 'RESERVED',
      reservationId,
      reservedAt: new Date(Date.now() - 120_000),
      reservationExpiresAt: new Date(Date.now() - 60_000),
      expiresAt: new Date(Date.now() + 60_000),
      decidedAt: new Date(),
      decidedBy: 'approver1',
      decisionComment: null,
      requestedAt: new Date(),
    };
    const approvals = {
      update: jest.fn().mockResolvedValue({ affected: 1 }),
    };
    const repository = {
      find: jest
        .fn()
        .mockResolvedValueOnce([staleReservation])
        .mockResolvedValueOnce([])
        .mockResolvedValueOnce([]),
    };
    const audit = { record: jest.fn() };
    const manager = { getRepository: jest.fn(() => approvals) };
    const dataSource = {
      transaction: jest.fn(
        async (
          callback: (value: typeof manager) => Promise<unknown>,
        ): Promise<unknown> => await callback(manager),
      ),
    };
    const service = new AccessApprovalService(
      repository as never,
      dataSource as never,
      audit as never,
    );

    await expect(service.listMine('petrov')).resolves.toEqual([]);

    expect(approvals.update).toHaveBeenCalledWith(
      { id: approval.id, status: 'RESERVED', reservationId },
      expect.objectContaining({ status: 'APPROVED', reservationId: null }),
    );
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({ eventTypeCode: 'ACCESS_APPROVAL_RELEASED' }),
      manager,
    );
  });
});
