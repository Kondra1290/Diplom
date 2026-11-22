import { createHash } from 'node:crypto';

import { UnauthorizedException } from '@nestjs/common';
import { Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { LdapService } from '../ldap/ldap.service';
import { TrustedDeviceEnrollment } from './trusted-device-enrollment.entity';
import { TrustedDeviceEnrollmentService } from './trusted-device-enrollment.service';
import { TrustedDeviceService } from './trusted-device.service';

describe('TrustedDeviceEnrollmentService', () => {
  it('invalidates the original one-time ticket after issuing a certificate', async () => {
    const secret = 'T'.repeat(43);
    const originalHash = createHash('sha256')
      .update(secret, 'utf8')
      .digest('base64url');
    const enrollment = {
      id: '550e8400-e29b-41d4-a716-446655440000',
      deviceId: '550e8400-e29b-41d4-a716-446655440001',
      deviceName: 'WINDOWS-VM',
      requestedBy: 'admin1',
      validityDays: 365,
      status: 'READY',
      expiresAt: new Date(Date.now() + 60_000),
      ticketSecretHash: originalHash,
      ticketConsumedAt: null,
      runSecretHash: null,
      claimedIp: null,
    } as TrustedDeviceEnrollment;
    const queryBuilder = {
      addSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(enrollment),
    };
    const repository = {
      createQueryBuilder: jest.fn().mockReturnValue(queryBuilder),
      save: jest.fn().mockImplementation((value) => Promise.resolve(value)),
    };
    const devices = {
      issueLocalAgentServerCertificate: jest.fn().mockResolvedValue({
        certificate: 'local-agent-issued',
        certificateChain: 'local-agent-chain',
        certificateSerial: '01',
      }),
      issueCertificate: jest.fn().mockResolvedValue({ certificate: 'issued' }),
    };
    const ldap = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'admin1',
        role: 'ADMIN',
        groups: [],
      }),
    };
    const subject = new TrustedDeviceEnrollmentService(
      repository as never,
      { findOneBy: jest.fn() } as never,
      devices as never,
      ldap as never,
      {} as AuditService,
      {} as never,
    );

    const result = await subject.submitCsr(
      enrollment.id,
      secret,
      '-----BEGIN CERTIFICATE REQUEST-----\ntest\n-----END CERTIFICATE REQUEST-----',
      '-----BEGIN CERTIFICATE REQUEST-----\nlocal-agent\n-----END CERTIFICATE REQUEST-----',
      '::ffff:192.0.2.10',
    );

    expect(result.runSecret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(enrollment.status).toBe('CERTIFICATE_ISSUED');
    expect(enrollment.ticketConsumedAt).toBeInstanceOf(Date);
    expect(enrollment.ticketSecretHash).not.toBe(originalHash);
    expect(enrollment.claimedIp).toBe('192.0.2.10');
    expect(result.localAgentCertificate).toBe('local-agent-issued');
    expect(repository.save).toHaveBeenCalledWith(enrollment);
  });

  it('does not finish an enrollment after its one-time ticket has expired', async () => {
    const enrollment = {
      id: '550e8400-e29b-41d4-a716-446655440000',
      deviceId: '550e8400-e29b-41d4-a716-446655440001',
      status: 'CERTIFICATE_ISSUED',
      expiresAt: new Date(Date.now() - 1),
      runSecretHash: 'unused-after-expiry',
      claimedIp: '192.0.2.10',
    } as TrustedDeviceEnrollment;
    const queryBuilder = {
      addSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(enrollment),
    };
    const repository = {
      createQueryBuilder: jest.fn().mockReturnValue(queryBuilder),
    };
    const devices = { verifyEnrollmentProof: jest.fn() };
    const ldap = { findIdentity: jest.fn() };
    const subject = new TrustedDeviceEnrollmentService(
      repository as unknown as Repository<TrustedDeviceEnrollment>,
      { findOneBy: jest.fn() } as never,
      devices as unknown as TrustedDeviceService,
      ldap as unknown as LdapService,
      {} as AuditService,
      {} as never,
    );

    await expect(
      subject.complete(
        enrollment.id,
        'A'.repeat(43),
        { challenge: 'A'.repeat(16), signature: 'A'.repeat(16) },
        '192.0.2.10',
      ),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    expect(devices.verifyEnrollmentProof).not.toHaveBeenCalled();
    expect(ldap.findIdentity).not.toHaveBeenCalled();
  });

  it('keeps the device pending until the local installer reports success', async () => {
    const secret = 'C'.repeat(43);
    const enrollment = {
      id: '550e8400-e29b-41d4-a716-446655440000',
      deviceId: '550e8400-e29b-41d4-a716-446655440001',
      deviceName: 'WINDOWS-VM',
      requestedBy: 'admin1',
      status: 'CERTIFICATE_ISSUED',
      expiresAt: new Date(Date.now() + 60_000),
      runSecretHash: createHash('sha256')
        .update(secret, 'utf8')
        .digest('base64url'),
      claimedIp: '192.0.2.10',
      completedAt: null,
      reportSecretHash: null,
    } as TrustedDeviceEnrollment;
    const queryBuilder = {
      addSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(enrollment),
    };
    const repository = {
      createQueryBuilder: jest.fn().mockReturnValue(queryBuilder),
      save: jest.fn().mockImplementation((value) => Promise.resolve(value)),
    };
    const request = {
      status: 'PACKAGE_ISSUED',
      enrollmentId: enrollment.id,
    };
    const devices = {
      verifyEnrollmentProof: jest.fn().mockResolvedValue({
        id: enrollment.deviceId,
        name: enrollment.deviceName,
        status: 'PENDING_PROOF',
      }),
      activateVerifiedEnrollment: jest.fn(),
    };
    const ldap = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'admin1',
        role: 'ADMIN',
        groups: [],
      }),
    };
    const subject = new TrustedDeviceEnrollmentService(
      repository as never,
      { findOneBy: jest.fn().mockResolvedValue(request) } as never,
      devices as never,
      ldap as never,
      {} as AuditService,
      {} as never,
    );

    const result = await subject.complete(
      enrollment.id,
      secret,
      { challenge: 'QQ==', signature: 'QQ==' },
      '::ffff:192.0.2.10',
    );

    expect(result).toEqual(
      expect.objectContaining({ status: 'PENDING_PROOF' }),
    );
    expect(enrollment.status).toBe('INSTALLATION_PENDING');
    expect(enrollment.completedAt).toBeNull();
    expect(enrollment.reportSecretHash).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(devices.verifyEnrollmentProof).toHaveBeenCalled();
    expect(devices.activateVerifiedEnrollment).not.toHaveBeenCalled();
  });

  it('marks the approved request completed only after the installed report', async () => {
    const secret = 'R'.repeat(43);
    const enrollment = {
      id: '550e8400-e29b-41d4-a716-446655440000',
      deviceId: '550e8400-e29b-41d4-a716-446655440001',
      deviceName: 'WINDOWS-VM',
      status: 'INSTALLATION_PENDING',
      expiresAt: new Date(Date.now() + 60_000),
      reportSecretHash: createHash('sha256')
        .update(secret, 'utf8')
        .digest('base64url'),
      claimedIp: '192.0.2.10',
    } as TrustedDeviceEnrollment;
    const queryBuilder = {
      addSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(enrollment),
    };
    const repository = {
      createQueryBuilder: jest.fn().mockReturnValue(queryBuilder),
    };
    const request = {
      id: '550e8400-e29b-41d4-a716-446655440002',
      enrollmentId: enrollment.id,
      status: 'PACKAGE_ISSUED',
      completedAt: null,
      failureMessage: null,
    };
    const enrollmentRequests = {
      findOneBy: jest.fn().mockResolvedValue(request),
    };
    const manager = {
      getRepository: jest.fn().mockReturnValue({ save: jest.fn() }),
    };
    const dataSource = {
      transaction: jest.fn(
        (callback: (value: typeof manager) => Promise<unknown>) =>
          callback(manager),
      ),
    };
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    const devices = {
      activateVerifiedEnrollment: jest.fn().mockResolvedValue({
        id: enrollment.deviceId,
        status: 'ACTIVE',
      }),
    };
    const ldap = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'admin1',
        role: 'ADMIN',
        groups: [],
      }),
    };
    const subject = new TrustedDeviceEnrollmentService(
      repository as never,
      enrollmentRequests as never,
      devices as never,
      ldap as never,
      audit as never,
      dataSource as never,
    );

    await expect(
      subject.reportInstalled(enrollment.id, secret, '::ffff:192.0.2.10'),
    ).resolves.toEqual({ status: 'COMPLETED' });
    expect(request.status).toBe('COMPLETED');
    expect(enrollment.status).toBe('COMPLETED');
    expect(enrollment.reportSecretHash).toBeNull();
    expect(devices.activateVerifiedEnrollment).toHaveBeenCalledWith(
      enrollment.deviceId,
      expect.objectContaining({ ipAddress: '::ffff:192.0.2.10' }),
      manager,
    );
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'TRUSTED_DEVICE_ENROLLMENT_COMPLETED',
      }),
      manager,
    );
  });

  it('does not activate a workstation when the installer reports after the approval deadline', async () => {
    const secret = 'L'.repeat(43);
    const enrollment = {
      id: '550e8400-e29b-41d4-a716-446655440000',
      deviceId: '550e8400-e29b-41d4-a716-446655440001',
      status: 'INSTALLATION_PENDING',
      expiresAt: new Date(Date.now() - 1),
      reportSecretHash: createHash('sha256')
        .update(secret, 'utf8')
        .digest('base64url'),
      claimedIp: '192.0.2.10',
    } as TrustedDeviceEnrollment;
    const queryBuilder = {
      addSelect: jest.fn().mockReturnThis(),
      where: jest.fn().mockReturnThis(),
      getOne: jest.fn().mockResolvedValue(enrollment),
    };
    const devices = { activateVerifiedEnrollment: jest.fn() };
    const subject = new TrustedDeviceEnrollmentService(
      { createQueryBuilder: jest.fn().mockReturnValue(queryBuilder) } as never,
      { findOneBy: jest.fn() } as never,
      devices as never,
      {} as LdapService,
      {} as AuditService,
      { transaction: jest.fn() } as never,
    );

    await expect(
      subject.reportInstalled(enrollment.id, secret, '192.0.2.10'),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    expect(devices.activateVerifiedEnrollment).not.toHaveBeenCalled();
  });
});
