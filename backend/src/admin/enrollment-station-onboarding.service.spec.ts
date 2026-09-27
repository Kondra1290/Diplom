import { ForbiddenException, UnauthorizedException } from '@nestjs/common';

import { EnrollmentStationOnboardingService } from './enrollment-station-onboarding.service';

describe('EnrollmentStationOnboardingService', () => {
  const actor = {
    username: 'admin1',
    displayName: 'Administrator',
    groups: ['admins'],
    role: 'user' as const,
    canManageSystem: true,
    canApproveAccess: false,
  };

  function createService(row: Record<string, unknown>) {
    const queryBuilder = {
      leftJoinAndSelect: jest.fn(),
      addSelect: jest.fn(),
      where: jest.fn(),
      getOne: jest.fn().mockResolvedValue(row),
    };
    queryBuilder.leftJoinAndSelect.mockReturnValue(queryBuilder);
    queryBuilder.addSelect.mockReturnValue(queryBuilder);
    queryBuilder.where.mockReturnValue(queryBuilder);
    const requests = {
      createQueryBuilder: jest.fn().mockReturnValue(queryBuilder),
      save: jest.fn().mockImplementation((value: object) => value),
      update: jest.fn().mockResolvedValue({ affected: 1 }),
      findOneBy: jest.fn().mockResolvedValue(row),
    };
    const auditService = { record: jest.fn().mockResolvedValue(undefined) };
    const service = new EnrollmentStationOnboardingService(
      requests as never,
      {} as never,
      {} as never,
      {} as never,
      auditService as never,
    );
    return { service, requests, auditService };
  }

  function approvedRequest() {
    return {
      id: '8ab1a153-43f0-4de1-8610-012c09f43143',
      name: 'pam-enrollment-station-02',
      hostName: 'secure-ws-02.corp.test',
      description: null,
      status: 'APPROVED',
      requestedBy: 'admin1',
      requestedAt: new Date('2026-09-10T08:00:00Z'),
      expiresAt: new Date('2026-09-11T08:00:00Z'),
      requestedValidityDays: 365,
      decidedBy: 'approver1',
      decidedAt: new Date('2026-09-10T08:05:00Z'),
      decisionComment: null,
      bootstrapCodeHash: null,
      bootstrapExpiresAt: null,
      bootstrapAttempts: 0,
      certificateSerial: null,
      certificateNotAfter: null,
      station: null,
      failureCode: null,
      failureMessage: null,
    };
  }

  it('returns a one-time code but stores only its hash', async () => {
    const row = approvedRequest();
    const { service, requests, auditService } = createService(row);

    const result = await service.issueBootstrap(row.id, { actor });

    expect(result.bootstrapCode).toHaveLength(43);
    expect(row.bootstrapCodeHash).toBeDefined();
    expect(row.bootstrapCodeHash).not.toBe(result.bootstrapCode);
    expect(row.status).toBe('BOOTSTRAP_READY');
    expect(requests.save).toHaveBeenCalledWith(row);
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'ENROLLMENT_STATION_BOOTSTRAP_ISSUED',
        objectName: row.name,
      }),
    );
  });

  it('rejects approval by the administrator who requested the station', async () => {
    const row = { ...approvedRequest(), status: 'PENDING_APPROVAL' };
    const { service } = createService(row);

    await expect(
      service.decide(row.id, 'APPROVED', actor),
    ).rejects.toBeInstanceOf(ForbiddenException);
  });

  it('counts an invalid bootstrap-code attempt without processing a CSR', async () => {
    const row = {
      ...approvedRequest(),
      status: 'BOOTSTRAP_READY',
      bootstrapCodeHash: 'not-the-presented-code-hash',
      bootstrapExpiresAt: new Date(Date.now() + 60_000),
    };
    const { service, requests } = createService(row);

    await expect(
      service.submitCsr(row.id, 'wrong-code', { csrPem: 'not-used' }),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    expect(requests.update).toHaveBeenCalledWith(
      { id: row.id },
      expect.objectContaining({ bootstrapAttempts: 1 }),
    );
  });
});
