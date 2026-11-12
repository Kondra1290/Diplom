import { createHash } from 'node:crypto';
import { ForbiddenException } from '@nestjs/common';

import {
  SoftwareCertificateEnrollmentApproverController,
  SoftwareCertificateEnrollmentController,
} from './software-certificate-enrollment.controller';

describe('SoftwareCertificateEnrollmentController', () => {
  it('downloads a self-contained installer with a verifiable checksum', async () => {
    const ticket = {
      enrollment: {
        username: 'admin2',
        trustedDevicePlatform: 'WINDOWS',
      },
    };
    const service = {
      issueApproved: jest.fn().mockResolvedValue(ticket),
      request: jest.fn(),
    };
    const scripts = {
      assertAvailable: jest.fn(),
      render: jest.fn().mockReturnValue('@echo off\r\n# installer'),
    };
    const ldap = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'admin1',
        canManageSystem: true,
      }),
    };
    const response = { setHeader: jest.fn() };
    const controller = new SoftwareCertificateEnrollmentController(
      service as never,
      scripts as never,
      ldap as never,
    );

    await expect(
      controller.download(
        'certificate-identity',
        '192.0.2.10',
        '11111111-1111-4111-8111-111111111111',
        response as never,
      ),
    ).resolves.toBe('@echo off\r\n# installer');

    expect(scripts.assertAvailable).toHaveBeenCalledTimes(1);
    expect(service.issueApproved).toHaveBeenCalledWith(
      '11111111-1111-4111-8111-111111111111',
      {
        actor: { username: 'admin1', canManageSystem: true },
        ipAddress: '192.0.2.10',
      },
    );
    expect(response.setHeader).toHaveBeenCalledWith(
      'X-Package-SHA256',
      createHash('sha256')
        .update('@echo off\r\n# installer', 'utf8')
        .digest('hex')
        .toUpperCase(),
    );
    expect(response.setHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store, max-age=0',
    );
    expect(response.setHeader).toHaveBeenCalledWith(
      'X-Installer-Platform',
      'WINDOWS',
    );
  });
});

describe('SoftwareCertificateEnrollmentApproverController', () => {
  it('allows a separate approver to approve a certificate request', async () => {
    const service = {
      decide: jest.fn().mockResolvedValue({ status: 'APPROVED' }),
    };
    const ldap = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'approver1',
        canApproveAccess: true,
        canManageSystem: false,
      }),
    };
    const controller = new SoftwareCertificateEnrollmentApproverController(
      service as never,
      ldap as never,
    );

    await expect(
      controller.approve(
        'certificate-identity',
        '192.0.2.11',
        '11111111-1111-4111-8111-111111111111',
        { comment: 'Согласовано' },
      ),
    ).resolves.toEqual({ status: 'APPROVED' });
    expect(service.decide).toHaveBeenCalledWith(
      '11111111-1111-4111-8111-111111111111',
      'APPROVED',
      'Согласовано',
      {
        actor: expect.objectContaining({ username: 'approver1' }),
        ipAddress: '192.0.2.11',
      },
    );
  });

  it('does not allow a system administrator to act as the approver', async () => {
    const service = { decide: jest.fn() };
    const ldap = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'admin1',
        canApproveAccess: true,
        canManageSystem: true,
      }),
    };
    const controller = new SoftwareCertificateEnrollmentApproverController(
      service as never,
      ldap as never,
    );

    await expect(
      controller.approve(
        'certificate-identity',
        '192.0.2.10',
        '11111111-1111-4111-8111-111111111111',
        {},
      ),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(service.decide).not.toHaveBeenCalled();
  });
});
