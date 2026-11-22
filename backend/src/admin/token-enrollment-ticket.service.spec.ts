import { ConflictException, UnauthorizedException } from '@nestjs/common';

import { TokenEnrollmentService } from './token-enrollment.service';
import type { TokenEnrollmentRequest } from './token-enrollment.entity';
import { HardwareToken } from '../auth/hardware-token.entity';

describe('TokenEnrollmentService one-time agent ticket', () => {
  it('rejects NEW before download when the physical token is registered', async () => {
    const row = {
      id: '11111111-1111-4111-8111-111111111111',
      username: 'admin2',
      operation: 'NEW',
      status: 'APPROVED',
      requestedBy: 'admin1',
      token: null,
    } as TokenEnrollmentRequest;
    const requestQuery = {
      leftJoinAndSelect: jest.fn().mockReturnThis(),
      addSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      setLock: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(row),
    };
    const tokenQuery = {
      where: jest.fn().mockReturnThis(),
      andWhere: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue({
        id: '22222222-2222-4222-8222-222222222222',
        deviceSerial: '985947052',
        status: 'ACTIVE',
      }),
    };
    const requestRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(requestQuery),
      save: jest.fn(),
    };
    const tokenRepository = {
      createQueryBuilder: jest.fn().mockReturnValue(tokenQuery),
    };
    const requests = {
      update: jest.fn().mockResolvedValue({ affected: 0 }),
      find: jest.fn().mockResolvedValue([]),
    };
    const dataSource = {
      transaction: jest.fn(async (work: (manager: unknown) => Promise<void>) =>
        work({
          getRepository: (entity: unknown) =>
            entity === HardwareToken ? tokenRepository : requestRepository,
        }),
      ),
    };
    const service = new TokenEnrollmentService(
      requests as never,
      {} as never,
      dataSource as never,
      {} as never,
      { record: jest.fn() } as never,
      {} as never,
      {} as never,
      {} as never,
    );

    await expect(
      service.issueEnrollmentTicket(
        row.id,
        {
          actor: {
            username: 'admin1',
            displayName: 'Admin',
            groups: [],
            role: 'user',
            canManageSystem: true,
            canApproveAccess: false,
          },
        },
        '985947052',
      ),
    ).rejects.toThrow('Этот физический токен уже зарегистрирован');
    expect(requestRepository.save).not.toHaveBeenCalled();
  });

  it('stores only a hash and rejects a different ticket', async () => {
    const row = {
      id: '11111111-1111-4111-8111-111111111111',
      username: 'ivanov',
      operation: 'NEW',
      status: 'APPROVED',
      requestedBy: 'admin1',
      requestedAt: new Date(),
      expiresAt: new Date(Date.now() + 60_000),
      requestedValidityDays: 365,
      decidedBy: 'approver1',
      decidedAt: new Date(),
      activationExpiresAt: new Date(Date.now() + 3 * 60_000),
      decisionComment: null,
      enrollmentSecretHash: null,
      enrollmentSecretExpiresAt: null,
      enrollmentSecretAttempts: 0,
      enrollmentSecretConsumedAt: null,
      enrollmentRunSecretHash: null,
      enrollmentRunExpiresAt: null,
      enrollmentRunClaimedAt: null,
      manufacturer: null,
      model: null,
      deviceSerial: null,
      providerName: null,
      containerId: null,
      assuranceLevel: null,
      csrPem: null,
      publicKeyFingerprint: null,
      certificatePem: null,
      certificateChainPem: null,
      certificateSerial: null,
      certificateFingerprint: null,
      certificateNotAfter: null,
      proofChallengeHash: null,
      proofExpiresAt: null,
      token: null,
      completedAt: null,
      failureCode: null,
      failureMessage: null,
    } as TokenEnrollmentRequest;
    const query = {
      leftJoinAndSelect: jest.fn(),
      addSelect: jest.fn(),
      update: jest.fn(),
      set: jest.fn(),
      where: jest.fn(),
      andWhere: jest.fn(),
      execute: jest.fn().mockResolvedValue({ affected: 0 }),
      getOne: jest.fn(),
      setLock: jest.fn(),
    };
    query.leftJoinAndSelect.mockReturnValue(query);
    query.addSelect.mockReturnValue(query);
    query.update.mockReturnValue(query);
    query.set.mockReturnValue(query);
    query.where.mockReturnValue(query);
    query.andWhere.mockReturnValue(query);
    query.setLock.mockReturnValue(query);
    query.getOne.mockResolvedValue(row);
    const requests = {
      createQueryBuilder: jest.fn().mockReturnValue(query),
      save: jest.fn((value: TokenEnrollmentRequest) => Promise.resolve(value)),
      increment: jest.fn().mockResolvedValue({ affected: 1 }),
      update: jest.fn().mockResolvedValue({ affected: 0 }),
      find: jest.fn().mockResolvedValue([]),
    };
    const dataSource = {
      transaction: jest.fn(async (work: (manager: unknown) => Promise<void>) =>
        work({
          getRepository: () => ({
            createQueryBuilder: () => query,
            save: requests.save,
          }),
        }),
      ),
    };
    const service = new TokenEnrollmentService(
      requests as never,
      {} as never,
      dataSource as never,
      {} as never,
      { record: jest.fn() } as never,
      {} as never,
      {} as never,
      {} as never,
    );
    const result = await service.issueEnrollmentTicket(row.id, {
      actor: {
        username: 'admin1',
        displayName: 'Admin',
        groups: [],
        role: 'user',
        canManageSystem: true,
        canApproveAccess: false,
      },
    });

    expect(result.enrollmentSecret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(row.enrollmentSecretHash).not.toBe(result.enrollmentSecret);
    await expect(
      service.issueEnrollmentTicket(row.id, {
        actor: {
          username: 'admin1',
          displayName: 'Admin',
          groups: [],
          role: 'user',
          canManageSystem: true,
          canApproveAccess: false,
        },
      }),
    ).rejects.toBeInstanceOf(ConflictException);
    await expect(
      service.claimEnrollmentRun(row.id, 'A'.repeat(43)),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    const run = await service.claimEnrollmentRun(
      row.id,
      result.enrollmentSecret,
    );
    expect(run.executionSecret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(row.enrollmentSecretConsumedAt).toBeInstanceOf(Date);
    expect(row.enrollmentRunSecretHash).not.toBe(run.executionSecret);
    await expect(
      service.getAgentJob(row.id, run.executionSecret),
    ).resolves.toEqual(
      expect.objectContaining({ id: row.id, status: 'READY_FOR_ENROLLMENT' }),
    );
    await expect(
      service.claimEnrollmentRun(row.id, result.enrollmentSecret),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    expect(requests.increment).toHaveBeenCalledWith(
      { id: row.id },
      'enrollmentSecretAttempts',
      1,
    );
  });
});
