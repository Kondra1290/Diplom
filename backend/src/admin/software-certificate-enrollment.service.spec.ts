import { createHash } from 'node:crypto';

import { ForbiddenException, UnauthorizedException } from '@nestjs/common';

import { SoftwareCertificateEnrollment } from './software-certificate-enrollment.entity';
import {
  type SoftwareCertificateKeyDeclaration,
  SoftwareCertificateEnrollmentService,
} from './software-certificate-enrollment.service';

function validateKeyProtectionForTest(
  service: SoftwareCertificateEnrollmentService,
  row: SoftwareCertificateEnrollment,
  declaration: SoftwareCertificateKeyDeclaration,
): string {
  const inspectable = service as unknown as {
    validateKeyProtection: (
      enrollment: SoftwareCertificateEnrollment,
      input: SoftwareCertificateKeyDeclaration,
    ) => string;
  };
  return inspectable.validateKeyProtection(row, declaration);
}

function expirationQueryBuilder() {
  return {
    update: jest.fn().mockReturnThis(),
    set: jest.fn().mockReturnThis(),
    where: jest.fn().mockReturnThis(),
    andWhere: jest.fn().mockReturnThis(),
    execute: jest.fn().mockResolvedValue({ affected: 0 }),
  };
}

describe('SoftwareCertificateEnrollmentService', () => {
  it('allows only the requesting administrator to download an approved installer', async () => {
    const expiry = expirationQueryBuilder();
    const row = {
      id: '11111111-1111-4111-8111-111111111111',
      username: 'petrov',
      trustedDevice: {
        id: '22222222-2222-4222-8222-222222222222',
        name: 'WS-01',
        platform: 'WINDOWS',
      },
      status: 'APPROVED',
      requestedBy: 'admin2',
      expiresAt: new Date(Date.now() + 60_000),
    } as SoftwareCertificateEnrollment;
    const load = {
      leftJoinAndSelect: jest.fn().mockReturnThis(),
      addSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(row),
    };
    const repository = {
      createQueryBuilder: jest
        .fn()
        .mockReturnValueOnce(expiry)
        .mockReturnValueOnce(load),
    };
    const service = new SoftwareCertificateEnrollmentService(
      repository as never,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
    );

    await expect(
      service.issueApproved(row.id, {
        actor: {
          username: 'admin1',
          role: 'admin',
          groups: ['admins'],
        } as never,
        ipAddress: '192.0.2.20',
      }),
    ).rejects.toBeInstanceOf(ForbiddenException);
  });

  it('creates a pending approval without exposing an installer secret', async () => {
    const expiry = expirationQueryBuilder();
    const repository = {
      createQueryBuilder: jest.fn().mockReturnValue(expiry),
      exists: jest.fn().mockResolvedValue(false),
      create: jest.fn((value: Record<string, unknown>) => value),
      save: jest.fn((value: Record<string, unknown>) =>
        Promise.resolve({
          ...value,
          id: '11111111-1111-4111-8111-111111111111',
          requestedAt: new Date('2026-10-21T12:00:00.000Z'),
        }),
      ),
    };
    const ldap = {
      findIdentity: jest.fn().mockResolvedValue({ username: 'petrov' }),
    };
    const trustedDevices = {
      list: jest.fn().mockResolvedValue([
        {
          id: '22222222-2222-4222-8222-222222222222',
          name: 'WS-01',
          platform: 'WINDOWS',
          assuranceLevel: 'TPM_DECLARED',
          status: 'ACTIVE',
          certificateSerial: '01AB23CD',
        },
      ]),
    };
    const certificates = {
      assertIssuanceAllowed: jest.fn().mockResolvedValue(undefined),
    };
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    const service = new SoftwareCertificateEnrollmentService(
      repository as never,
      ldap as never,
      trustedDevices as never,
      certificates as never,
      audit as never,
    );
    const result = await service.request(
      {
        username: 'Petrov',
        trustedDeviceId: '22222222-2222-4222-8222-222222222222',
        validityDays: 365,
      },
      {
        actor: {
          username: 'admin1',
          role: 'ADMIN',
          groups: ['pam-admins'],
        } as never,
        ipAddress: '192.0.2.20',
      },
    );

    expect(expiry.set).toHaveBeenCalledWith(
      expect.objectContaining({
        status: 'EXPIRED',
        runSecretHash: null,
        proofChallengeHash: null,
      }),
    );
    expect(expiry.andWhere).toHaveBeenCalledWith('username = :username', {
      username: 'petrov',
    });
    expect(result).toMatchObject({
      username: 'petrov',
      trustedDevicePlatform: 'WINDOWS',
      status: 'PENDING_APPROVAL',
    });
    expect(result).not.toHaveProperty('enrollmentSecret');
  });

  it('allows the requesting administrator to cancel an approved enrollment', async () => {
    const expiry = expirationQueryBuilder();
    const row = {
      id: '11111111-1111-4111-8111-111111111111',
      username: 'petrov',
      trustedDevice: {
        id: '22222222-2222-4222-8222-222222222222',
        name: 'HOST-01',
        platform: 'WINDOWS',
      },
      status: 'APPROVED',
      requestedBy: 'admin1',
      requestedAt: new Date('2026-11-06T12:00:00.000Z'),
      decidedBy: 'approver1',
      decidedAt: new Date('2026-11-06T12:01:00.000Z'),
      decisionComment: null,
      expiresAt: new Date('2026-11-13T12:00:00.000Z'),
      enrollmentSecretHash: 'reserved-secret',
      enrollmentSecretConsumedAt: null,
      runSecretHash: null,
      proofChallengeHash: null,
      proofExpiresAt: null,
      completedAt: null,
      certificateSerial: null,
      certificateNotAfter: null,
      keyProtection: null,
      keyAttestationLevel: null,
      failureMessage: null,
    } as unknown as SoftwareCertificateEnrollment;
    const load = {
      leftJoinAndSelect: jest.fn().mockReturnThis(),
      addSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(row),
    };
    const repository = {
      createQueryBuilder: jest
        .fn()
        .mockReturnValueOnce(expiry)
        .mockReturnValueOnce(load),
      save: jest.fn((value: SoftwareCertificateEnrollment) =>
        Promise.resolve(value),
      ),
    };
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    const service = new SoftwareCertificateEnrollmentService(
      repository as never,
      {} as never,
      {} as never,
      {} as never,
      audit as never,
    );

    const result = await service.cancel(row.id, {
      actor: {
        username: 'admin1',
        role: 'admin',
        groups: ['admins'],
      } as never,
      ipAddress: '192.0.2.20',
    });

    expect(result.status).toBe('CANCELLED');
    expect(row.enrollmentSecretConsumedAt).toBeInstanceOf(Date);
    expect(row.decisionComment).toBe('Отменена инициатором');
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'SOFTWARE_CERTIFICATE_ENROLLMENT_CANCELLED',
        objectName: 'petrov',
      }),
    );
  });

  it('consumes the ticket after a workstation proof and normalizes its address', async () => {
    const secret = 'S'.repeat(43);
    const challenge = Buffer.alloc(32, 7);
    const enrollment = {
      id: '11111111-1111-4111-8111-111111111111',
      username: 'petrov',
      trustedDevice: {
        id: '22222222-2222-4222-8222-222222222222',
        name: 'WS-01',
      },
      status: 'READY',
      requestedBy: 'admin1',
      requestedAt: new Date(),
      expiresAt: new Date(Date.now() + 60_000),
      enrollmentSecretHash: createHash('sha256')
        .update(secret, 'utf8')
        .digest('base64url'),
      enrollmentSecretConsumedAt: null,
      runSecretHash: null,
      claimedAt: null,
      claimedIp: null,
      deviceChallengeHash: createHash('sha256')
        .update(challenge)
        .digest('base64url'),
      certificateSerial: null,
      certificateNotAfter: null,
      keyPlatform: null,
      keyProvider: null,
      keyProtection: null,
      keyAttestationLevel: null,
      failureMessage: null,
    } as SoftwareCertificateEnrollment;
    const expiry = expirationQueryBuilder();
    const load = {
      leftJoinAndSelect: jest.fn().mockReturnThis(),
      addSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(enrollment),
    };
    const claim = {
      update: jest.fn().mockReturnThis(),
      set: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      andWhere: jest.fn().mockReturnThis(),
      execute: jest.fn().mockResolvedValue({ affected: 1 }),
    };
    const repository = {
      createQueryBuilder: jest
        .fn()
        .mockReturnValueOnce(expiry)
        .mockReturnValueOnce(load)
        .mockReturnValueOnce(claim),
    };
    const trustedDevices = {
      verifyWorkstationProof: jest.fn().mockResolvedValue({ status: 'ACTIVE' }),
    };
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    const service = new SoftwareCertificateEnrollmentService(
      repository as never,
      {} as never,
      trustedDevices as never,
      {} as never,
      audit as never,
    );

    const result = await service.claim(
      enrollment.id,
      secret,
      {
        challenge: challenge.toString('base64'),
        signature: Buffer.alloc(256, 3).toString('base64'),
      },
      '::ffff:192.0.2.10',
    );

    expect(result.runSecret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(enrollment.status).toBe('CLAIMED');
    expect(enrollment.enrollmentSecretConsumedAt).toBeInstanceOf(Date);
    expect(enrollment.claimedIp).toBe('192.0.2.10');
    expect(trustedDevices.verifyWorkstationProof).toHaveBeenCalledWith(
      enrollment.trustedDevice.id,
      challenge,
      Buffer.alloc(256, 3),
    );
    expect(claim.execute).toHaveBeenCalledTimes(1);
    expect(claim.set).toHaveBeenCalledWith(
      expect.objectContaining({
        status: 'CLAIMED',
        claimedIp: '192.0.2.10',
      }),
    );
  });

  it.each([
    ['WINDOWS', 'Microsoft Platform Crypto Provider', 'WINDOWS_TPM'],
    ['LINUX', 'tpm2-openssl', 'LINUX_TPM2'],
  ] as const)(
    'accepts only the approved %s TPM provider declaration',
    (platform, provider, expectedProtection) => {
      const service = new SoftwareCertificateEnrollmentService(
        {} as never,
        {} as never,
        {} as never,
        {} as never,
        {} as never,
      );
      const row = new SoftwareCertificateEnrollment();
      row.trustedDevice = { platform } as never;

      expect(
        validateKeyProtectionForTest(service, row, {
          format: 'PAM_TPM_DECLARATION_V1',
          platform,
          provider,
          hardwareBacked: true,
          exportable: false,
          keyReference: 'pam-user-test',
        }),
      ).toBe(expectedProtection);
      expect(() => {
        validateKeyProtectionForTest(service, row, {
          format: 'PAM_TPM_DECLARATION_V1',
          platform,
          provider: 'software-provider',
          hardwareBacked: true,
          exportable: false,
          keyReference: 'pam-user-test',
        });
      }).toThrow(UnauthorizedException);
    },
  );

  it('rejects a TPM declaration for a platform other than the selected device', () => {
    const service = new SoftwareCertificateEnrollmentService(
      {} as never,
      {} as never,
      {} as never,
      {} as never,
      {} as never,
    );
    const row = new SoftwareCertificateEnrollment();
    row.trustedDevice = { platform: 'WINDOWS' } as never;

    expect(() => {
      validateKeyProtectionForTest(service, row, {
        format: 'PAM_TPM_DECLARATION_V1',
        platform: 'LINUX',
        provider: 'tpm2-openssl',
        hardwareBacked: true,
        exportable: false,
        keyReference: '0x81000001',
      });
    }).toThrow(UnauthorizedException);
  });
});
