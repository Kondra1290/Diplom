import {
  BadRequestException,
  ForbiddenException,
  GoneException,
} from '@nestjs/common';
import { Test } from '@nestjs/testing';

import { DemoCertificateRevocationService } from '../auth/demo-certificate-revocation.service';
import { LdapService } from '../ldap/ldap.service';
import { CertificateAdministrationController } from './certificate-administration.controller';
import { DemoCertificateAdministrationService } from './certificate-administration.service';
import { ClientCertificateActionRequestService } from './client-certificate-action-request.service';

describe('CertificateAdministrationController', () => {
  const administrationService = {
    findKnownDemoCertificates: jest.fn(),
    findAuthenticationBindings: jest.fn(),
    findCurrentAuthenticationBindings: jest.fn(),
    revoke: jest.fn(),
    suspend: jest.fn(),
    restore: jest.fn(),
    issue: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };
  const certificateActions = {
    list: jest.fn(),
    request: jest.fn(),
    cancel: jest.fn(),
    decide: jest.fn(),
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
          provide: ClientCertificateActionRequestService,
          useValue: certificateActions,
        },
        {
          provide: DemoCertificateRevocationService,
          useValue: {
            isRevoked: jest.fn().mockResolvedValue(false),
          },
        },
      ],
    }).compile();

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

  it('returns authentication bindings to a system administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });
    administrationService.findAuthenticationBindings.mockResolvedValue([
      { id: 'certificate:CERT01', kind: 'CERTIFICATE' },
      { id: 'token:TOKEN01', kind: 'TOKEN' },
    ]);

    await expect(controller.listBindings('admin1')).resolves.toEqual([
      { id: 'certificate:CERT01', kind: 'CERTIFICATE' },
      { id: 'token:TOKEN01', kind: 'TOKEN' },
    ]);
  });

  it('returns one current authentication binding per user', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });
    administrationService.findCurrentAuthenticationBindings.mockResolvedValue([
      { id: 'token:TOKEN01', kind: 'TOKEN', username: 'admin1' },
    ]);

    await expect(controller.listCurrentBindings('admin1')).resolves.toEqual([
      { id: 'token:TOKEN01', kind: 'TOKEN', username: 'admin1' },
    ]);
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
    expect(certificateActions.request).not.toHaveBeenCalled();
  });

  it('creates an approval request instead of revoking another certificate directly', async () => {
    const actor = {
      username: 'admin1',
      role: 'user' as const,
      groups: ['admins'],
      canManageSystem: true,
    };
    ldapService.findIdentity.mockResolvedValue(actor);
    certificateActions.request.mockResolvedValue({
      id: '8e2f0ab0-2f12-4fa6-b383-a40af020ed33',
      certificateSerial: '02ABCD',
      ownerUsername: 'admin2',
      action: 'REVOKE',
      status: 'PENDING',
    });

    await expect(
      controller.revoke('admin1', '01ABCD', '127.0.0.1', {
        serialNumber: '02ABCD',
      }),
    ).resolves.toEqual(expect.objectContaining({ status: 'PENDING' }));
    expect(certificateActions.request).toHaveBeenCalledWith(
      '02ABCD',
      'REVOKE',
      { actor, ipAddress: '127.0.0.1' },
    );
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
    expect(certificateActions.request).not.toHaveBeenCalled();
  });

  it('creates an approval request instead of restoring a certificate directly', async () => {
    const actor = {
      username: 'admin1',
      role: 'user' as const,
      groups: ['admins'],
      canManageSystem: true,
    };
    ldapService.findIdentity.mockResolvedValue(actor);
    certificateActions.request.mockResolvedValue({
      id: 'b1020553-e0cb-41b8-a920-5008eed6da7f',
      certificateSerial: '02ABCD',
      ownerUsername: 'admin2',
      action: 'RESTORE',
      status: 'PENDING',
    });

    await expect(
      controller.restore('admin1', '127.0.0.1', {
        serialNumber: '02ABCD',
      }),
    ).resolves.toEqual(expect.objectContaining({ status: 'PENDING' }));
    expect(certificateActions.request).toHaveBeenCalledWith(
      '02ABCD',
      'RESTORE',
      { actor, ipAddress: '127.0.0.1' },
    );
    expect(administrationService.restore).not.toHaveBeenCalled();
  });

  it('rejects the legacy transferable PFX issuance route', async () => {
    const actor = {
      username: 'admin1',
      role: 'user' as const,
      groups: ['admins'],
      canManageSystem: true,
    };
    ldapService.findIdentity.mockResolvedValue(actor);

    await expect(controller.issue('admin1')).rejects.toBeInstanceOf(
      GoneException,
    );
    expect(administrationService.issue).not.toHaveBeenCalled();
  });
});
