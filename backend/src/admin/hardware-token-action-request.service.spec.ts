import { ConflictException } from '@nestjs/common';

import { HardwareToken } from '../auth/hardware-token.entity';
import { HardwareTokenActionRequestService } from './hardware-token-action-request.service';

describe('HardwareTokenActionRequestService', () => {
  const administrator = {
    actor: {
      username: 'admin1',
      displayName: 'Administrator',
      groups: ['admins'],
      role: 'user' as const,
      canManageSystem: true,
    },
    ipAddress: '127.0.0.1',
  };
  const approver = {
    actor: {
      username: 'approver1',
      displayName: 'Approver',
      groups: ['approvers'],
      role: 'approver' as const,
      canManageSystem: false,
    },
    ipAddress: '127.0.0.2',
  };
  const token = {
    id: '61ae95ba-7689-45b4-aa46-2aac8d61b164',
    ownerUsername: 'ivanov',
    deviceSerial: '985947052',
    certificateSerial: 'AA01',
    status: 'ACTIVE',
    suspendedAt: null,
    revokedAt: null,
  };

  function createService(
    requestedBy = 'admin1',
    action: 'SUSPEND' | 'RESTORE' | 'REVOKE' = 'SUSPEND',
  ) {
    const actionToken = {
      ...token,
      status: action === 'RESTORE' ? 'SUSPENDED' : 'ACTIVE',
      suspendedAt: action === 'RESTORE' ? new Date() : null,
    };
    const pendingRequest = {
      id: '75965f70-b4ee-4596-b4a5-79f631d49d47',
      tokenId: token.id,
      token: { ...actionToken },
      action,
      status: 'PENDING',
      requestedBy,
      requestedAt: new Date(),
      decidedBy: null,
      decidedAt: null,
      decisionComment: null,
    };
    const requests = {
      find: jest.fn().mockResolvedValue([]),
      existsBy: jest.fn().mockResolvedValue(false),
    };
    const tokens = {
      findOneBy: jest.fn().mockResolvedValue({ ...actionToken }),
    };
    const requestQuery = {
      innerJoinAndSelect: jest.fn(),
      where: jest.fn(),
      setLock: jest.fn(),
      getOne: jest.fn().mockResolvedValue(pendingRequest),
    };
    requestQuery.innerJoinAndSelect.mockReturnValue(requestQuery);
    requestQuery.where.mockReturnValue(requestQuery);
    requestQuery.setLock.mockReturnValue(requestQuery);
    const tokenQuery = {
      where: jest.fn(),
      setLock: jest.fn(),
      getOne: jest.fn().mockResolvedValue({ ...actionToken }),
    };
    tokenQuery.where.mockReturnValue(tokenQuery);
    tokenQuery.setLock.mockReturnValue(tokenQuery);
    const requestRepository = {
      create: jest.fn().mockImplementation((value: object) => value),
      save: jest.fn().mockImplementation((value: object) =>
        Promise.resolve({
          id: pendingRequest.id,
          requestedAt: pendingRequest.requestedAt,
          ...value,
        }),
      ),
      createQueryBuilder: jest.fn().mockReturnValue(requestQuery),
    };
    const tokenRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(tokenQuery),
      save: jest.fn().mockImplementation((value: object) => value),
    };
    const manager = {
      getRepository: jest.fn((entity: unknown) =>
        entity === HardwareToken ? tokenRepository : requestRepository,
      ),
      query: jest.fn().mockResolvedValue(undefined),
    };
    const dataSource = {
      transaction: jest.fn(
        (callback: (value: typeof manager) => Promise<unknown>) =>
          callback(manager),
      ),
    };
    const auditService = { record: jest.fn().mockResolvedValue(undefined) };
    const accessSessions = {
      closeUserSessions: jest.fn().mockResolvedValue(undefined),
    };
    const trustedDeviceSessions = {
      revokeUserCertificateSessions: jest.fn().mockResolvedValue(1),
    };
    const ldapService = {
      findExistingUsernames: jest
        .fn()
        .mockResolvedValue(new Set([token.ownerUsername])),
    };
    const service = new HardwareTokenActionRequestService(
      requests as never,
      tokens as never,
      dataSource as never,
      auditService as never,
      accessSessions as never,
      ldapService as never,
      trustedDeviceSessions as never,
    );
    return {
      service,
      requests,
      requestRepository,
      tokenRepository,
      accessSessions,
      trustedDeviceSessions,
      tokens,
      auditService,
      ldapService,
      manager,
    };
  }

  it('creates a pending suspension request without changing the token', async () => {
    const { service, requestRepository, tokenRepository, auditService } =
      createService();

    await expect(
      service.request(token.id, 'SUSPEND', administrator),
    ).resolves.toEqual(
      expect.objectContaining({ action: 'SUSPEND', status: 'PENDING' }),
    );

    expect(tokenRepository.save).not.toHaveBeenCalled();
    expect(requestRepository.save).toHaveBeenCalled();
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'HARDWARE_TOKEN_ACTION_REQUESTED',
      }),
      expect.anything(),
    );
  });

  it('rejects an action when the token owner no longer exists', async () => {
    const { service, ldapService, requestRepository } = createService();
    ldapService.findExistingUsernames.mockResolvedValueOnce(new Set());

    await expect(
      service.request(token.id, 'SUSPEND', administrator),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(requestRepository.save).not.toHaveBeenCalled();
  });

  it('rejects an action requested by the token owner', async () => {
    const { service, tokens, requestRepository } = createService();
    tokens.findOneBy.mockResolvedValueOnce({
      ...token,
      ownerUsername: 'admin1',
    });

    await expect(
      service.request(token.id, 'REVOKE', administrator),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(requestRepository.save).not.toHaveBeenCalled();
  });

  it('applies the requested state only after an independent approval', async () => {
    const {
      service,
      tokenRepository,
      accessSessions,
      trustedDeviceSessions,
      auditService,
    } = createService();

    await expect(
      service.decide(
        '75965f70-b4ee-4596-b4a5-79f631d49d47',
        'APPROVED',
        undefined,
        approver,
      ),
    ).resolves.toEqual(expect.objectContaining({ status: 'APPROVED' }));

    expect(tokenRepository.save).toHaveBeenCalledWith(
      expect.objectContaining({ status: 'SUSPENDED' }),
    );
    expect(accessSessions.closeUserSessions).toHaveBeenCalledWith('ivanov');
    expect(
      trustedDeviceSessions.revokeUserCertificateSessions,
    ).toHaveBeenCalledWith('ivanov', 'AA01');
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'HARDWARE_TOKEN_ACTION_APPROVED',
        actorUsername: 'approver1',
      }),
      expect.anything(),
    );
  });

  it('restores a suspended token only after an independent approval', async () => {
    const {
      service,
      requestRepository,
      tokenRepository,
      accessSessions,
      trustedDeviceSessions,
    } = createService('admin1', 'RESTORE');

    await expect(
      service.request(token.id, 'RESTORE', administrator),
    ).resolves.toEqual(
      expect.objectContaining({ action: 'RESTORE', status: 'PENDING' }),
    );
    expect(requestRepository.save).toHaveBeenCalled();
    expect(tokenRepository.save).not.toHaveBeenCalled();

    await expect(
      service.decide(
        '75965f70-b4ee-4596-b4a5-79f631d49d47',
        'APPROVED',
        undefined,
        approver,
      ),
    ).resolves.toEqual(expect.objectContaining({ status: 'APPROVED' }));

    expect(tokenRepository.save).toHaveBeenCalledWith(
      expect.objectContaining({
        status: 'ACTIVE',
        suspendedAt: null,
        lastRestoredAt: expect.any(Date),
      }),
    );
    expect(accessSessions.closeUserSessions).not.toHaveBeenCalled();
    expect(
      trustedDeviceSessions.revokeUserCertificateSessions,
    ).not.toHaveBeenCalled();
  });

  it('does not allow the requester to approve their own request', async () => {
    const { service, tokenRepository } = createService('approver1');

    await expect(
      service.decide(
        '75965f70-b4ee-4596-b4a5-79f631d49d47',
        'APPROVED',
        undefined,
        approver,
      ),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(tokenRepository.save).not.toHaveBeenCalled();
  });

  it('does not execute a legacy request created by the token owner', async () => {
    const { service, tokenRepository } = createService('ivanov');

    await expect(
      service.decide(
        '75965f70-b4ee-4596-b4a5-79f631d49d47',
        'APPROVED',
        undefined,
        approver,
      ),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(tokenRepository.save).not.toHaveBeenCalled();
  });

  it('allows the requester to cancel a pending action', async () => {
    const { service, requestRepository, auditService } = createService();

    await expect(
      service.cancel('75965f70-b4ee-4596-b4a5-79f631d49d47', administrator),
    ).resolves.toEqual(
      expect.objectContaining({
        status: 'CANCELLED',
        decidedBy: 'admin1',
      }),
    );
    expect(requestRepository.save).toHaveBeenCalledWith(
      expect.objectContaining({ status: 'CANCELLED' }),
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'HARDWARE_TOKEN_ACTION_CANCELLED',
      }),
      expect.anything(),
    );
  });

  it('does not allow another administrator to cancel the request', async () => {
    const { service, requestRepository } = createService('other-admin');

    await expect(
      service.cancel('75965f70-b4ee-4596-b4a5-79f631d49d47', administrator),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(requestRepository.save).not.toHaveBeenCalled();
  });

  it('cancels first-use enrollment when a token revocation is approved', async () => {
    const { service, manager } = createService('admin1', 'REVOKE');

    await service.decide(
      '75965f70-b4ee-4596-b4a5-79f631d49d47',
      'APPROVED',
      undefined,
      approver,
    );

    expect(manager.query).toHaveBeenCalledWith(
      expect.stringContaining("failure_code = 'TOKEN_REVOKED'"),
      [token.id],
    );
  });
});
