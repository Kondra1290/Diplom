import { BadRequestException, ForbiddenException } from '@nestjs/common';
import { Test } from '@nestjs/testing';

import { DemoCertificateRevocationService } from '../auth/demo-certificate-revocation.service';
import { LdapService } from '../ldap/ldap.service';
import { CertificateAdministrationController } from './certificate-administration.controller';
import { AdministratorStationGuard } from '../auth/administrator-station.guard';
import { DemoCertificateAdministrationService } from './certificate-administration.service';

describe('CertificateAdministrationController', () => {
  const administrationService = {
    findKnownDemoCertificates: jest.fn(),
    revoke: jest.fn(),
    suspend: jest.fn(),
    restore: jest.fn(),
    issue: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };
  let controller: CertificateAdministrationController;

  beforeEach(async () => {
    jest.clearAllMocks();

    const module = await Test.createTestingModule({
      controllers: [CertificateAdministrationController],
      providers: [
        {
          provide: DemoCertificateAdministrationService,
          useValue: administrationService,
        },
        {
          provide: LdapService,
          useValue: ldapService,
        },
        {
          provide: DemoCertificateRevocationService,
          useValue: {
            isRevoked: jest.fn().mockResolvedValue(false),
          },
        },
      ],
    })
      .overrideGuard(AdministratorStationGuard)
      .useValue({ canActivate: jest.fn().mockReturnValue(true) })
      .compile();

    controller = module.get(CertificateAdministrationController);
  });

  it('returns revocations to a system administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });
    administrationService.findKnownDemoCertificates.mockResolvedValue([
      { status: 'ACTIVE' },
    ]);

    await expect(controller.list('admin1')).resolves.toEqual([
      { status: 'ACTIVE' },
    ]);
  });

  it('rejects a non-administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'petrov',
      role: 'user',
      groups: ['employees'],
      canManageSystem: false,
    });

    await expect(controller.list('petrov')).rejects.toBeInstanceOf(
      ForbiddenException,
    );
  });

  it('prevents revocation of the current session certificate', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });
    await expect(
      controller.revoke('admin1', '01:AB:CD', '127.0.0.1', {
        serialNumber: '01ABCD',
      }),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(administrationService.revoke).not.toHaveBeenCalled();
  });

  it('prevents suspension of the current session certificate', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });

    await expect(
      controller.suspend('admin1', '01:AB:CD', '127.0.0.1', {
        serialNumber: '01ABCD',
      }),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(administrationService.suspend).not.toHaveBeenCalled();
  });

  it('issues a PFX only after verifying the LDAP user', async () => {
    const actor = {
      username: 'admin1',
      role: 'user' as const,
      groups: ['admins'],
      canManageSystem: true,
    };
    const send = jest.fn();
    const setHeader = jest.fn();
    ldapService.findIdentity
      .mockResolvedValueOnce(actor)
      .mockResolvedValueOnce({ username: 'petrov' });
    administrationService.issue.mockResolvedValue({
      filename: 'petrov.pfx',
      serialNumber: 'ABC123',
      pfx: Buffer.from('pfx'),
    });
    const body = {
      username: 'petrov',
      pfxPassword: 'strong-password',
      validityDays: 365,
    };

    await controller.issue('admin1', '127.0.0.1', body, {
      setHeader,
      send,
    } as never);

    expect(ldapService.findIdentity).toHaveBeenNthCalledWith(2, 'petrov');
    expect(administrationService.issue).toHaveBeenCalledWith(
      'petrov',
      'strong-password',
      365,
      { actor, ipAddress: '127.0.0.1' },
    );
    expect(send).toHaveBeenCalledWith(Buffer.from('pfx'));
    expect(body.pfxPassword).toBe('');
  });
});
