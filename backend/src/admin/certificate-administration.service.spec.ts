import { ConflictException, NotFoundException } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { DataSource } from 'typeorm';

import { AccessSessionService } from '../access/access-session.service';
import { AuditService } from '../audit/audit.service';
import { DemoCertificateRegistryService } from '../auth/demo-certificate-registry.service';
import { DemoCertificateRevocation } from '../auth/demo-certificate-revocation.entity';
import { HardwareTokenValidationService } from '../auth/hardware-token-validation.service';
import { TrustedDeviceAccessService } from '../auth/trusted-device-access.service';
import { LdapService } from '../ldap/ldap.service';
import { DemoCertificateAdministrationService } from './certificate-administration.service';

describe('DemoCertificateAdministrationService', () => {
  const dataSource = {
    getRepository: jest.fn(),
    transaction: jest.fn(),
  };
  const auditService = {
    record: jest.fn(),
  };
  const hardwareTokens = {
    listRegisteredCertificateSerials: jest.fn().mockResolvedValue([]),
    hasBoundTokenForOwner: jest.fn().mockResolvedValue(false),
  };
  const demoCertificates = {
    listKnownCertificates: jest.fn(),
    hasBoundCertificateForUser: jest.fn().mockResolvedValue(false),
  };
  const ldapService = {
    findExistingUsernames: jest.fn(),
  };
  const accessSessions = {
    closeUserSessions: jest.fn().mockResolvedValue(0),
  };
  const trustedDeviceSessions = {
    revokeUserCertificateSessions: jest.fn().mockResolvedValue(0),
  };
  let service: DemoCertificateAdministrationService;

  beforeEach(async () => {
    jest.clearAllMocks();
    hardwareTokens.listRegisteredCertificateSerials.mockResolvedValue([]);
    hardwareTokens.hasBoundTokenForOwner.mockResolvedValue(false);
    demoCertificates.hasBoundCertificateForUser.mockResolvedValue(false);
    ldapService.findExistingUsernames.mockImplementation(
      (usernames: string[]) =>
        new Set(usernames.map((username) => username.toLowerCase())),
    );
    demoCertificates.listKnownCertificates.mockReturnValue([
      {
        sourceFilename: 'admin1-CERT01-cert.pem',
        serialNumber: 'CERT01',
        commonName: 'admin1',
        validFrom: new Date('2026-01-01T00:00:00Z'),
        validTo: new Date('2028-01-01T00:00:00Z'),
      },
      {
        sourceFilename: 'admin2-CERT02-cert.pem',
        serialNumber: 'CERT02',
        commonName: 'admin2',
        validFrom: new Date('2026-01-01T00:00:00Z'),
        validTo: new Date('2028-01-01T00:00:00Z'),
      },
    ]);

    const module = await Test.createTestingModule({
      providers: [
        DemoCertificateAdministrationService,
        {
          provide: DataSource,
          useValue: dataSource,
        },
        {
          provide: AuditService,
          useValue: auditService,
        },
        {
          provide: HardwareTokenValidationService,
          useValue: hardwareTokens,
        },
        {
          provide: DemoCertificateRegistryService,
          useValue: demoCertificates,
        },
        {
          provide: LdapService,
          useValue: ldapService,
        },
        {
          provide: AccessSessionService,
          useValue: accessSessions,
        },
        {
          provide: TrustedDeviceAccessService,
          useValue: trustedDeviceSessions,
        },
      ],
    }).compile();

    service = module.get(DemoCertificateAdministrationService);
  });

  it('lists issued client certificates without requiring uploaded files', async () => {
    const find = jest.fn().mockResolvedValue([
      {
        serialNumber: '01AB',
        commonName: 'petrov',
        reason: 'Test',
        active: false,
        revokedAt: new Date('2026-07-30T12:00:00Z'),
        restoredAt: new Date('2026-07-30T12:05:00Z'),
      },
    ]);
    dataSource.getRepository.mockReturnValue({ find });

    const certificates = await service.findKnownDemoCertificates();

    expect(certificates).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          commonName: 'admin1',
          status: 'ACTIVE',
        }),
        expect.objectContaining({
          commonName: 'admin2',
          status: 'ACTIVE',
        }),
      ]),
    );
    expect(certificates).not.toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          commonName: 'password-manager-backend-opa',
        }),
        expect.objectContaining({
          commonName: 'password-manager-backend-postgres',
        }),
        expect.objectContaining({
          commonName: 'pam-enrollment-station-01',
        }),
      ]),
    );
    expect(find).toHaveBeenCalledWith();
  });

  it('excludes registered hardware certificates from the demo registry', async () => {
    dataSource.getRepository.mockReturnValue({
      find: jest.fn().mockResolvedValue([]),
    });
    const initial = await service.findKnownDemoCertificates();
    const admin2 = initial.find(
      (certificate) => certificate.commonName === 'admin2',
    );
    expect(admin2).toBeDefined();

    hardwareTokens.listRegisteredCertificateSerials.mockResolvedValueOnce([
      admin2!.serialNumber,
    ]);
    const separated = await service.findKnownDemoCertificates();

    expect(separated).not.toEqual(
      expect.arrayContaining([
        expect.objectContaining({ serialNumber: admin2!.serialNumber }),
      ]),
    );
  });

  it('combines certificates and tokens into separate binding rows', async () => {
    demoCertificates.listKnownCertificates.mockReturnValue([
      {
        sourceFilename: 'ivanov-cert.pem',
        serialNumber: 'CERT01',
        commonName: 'ivanov',
        validFrom: new Date('2026-01-02T03:04:05Z'),
        validTo: new Date('2027-01-02T03:04:05Z'),
      },
    ]);
    const revocationRepository = {
      find: jest.fn().mockResolvedValue([
        {
          serialNumber: 'CERT01',
          commonName: 'ivanov',
          active: false,
          lifecycleStatus: 'RESTORED',
          revokedAt: new Date('2026-03-01T10:00:00Z'),
          restoredAt: new Date('2026-03-01T11:00:00Z'),
          lastSuspendedAt: new Date('2026-03-01T10:00:00Z'),
          lastRestoredAt: new Date('2026-03-01T11:00:00Z'),
        },
      ]),
    };
    const tokenRepository = {
      find: jest.fn().mockResolvedValue([
        {
          id: 'token-1',
          ownerUsername: 'petrov',
          deviceSerial: '985947052',
          certificateSerial: 'TOKENCERT01',
          certificateNotAfter: new Date('2027-05-01T00:00:00Z'),
          createdAt: new Date('2026-05-01T00:00:00Z'),
          lastSuspendedAt: null,
          lastRestoredAt: null,
          suspendedAt: null,
          revokedAt: null,
          status: 'ACTIVE',
        },
      ]),
    };
    dataSource.getRepository.mockImplementation((entity: unknown) =>
      entity === DemoCertificateRevocation
        ? revocationRepository
        : tokenRepository,
    );
    ldapService.findExistingUsernames.mockResolvedValueOnce(
      new Set(['petrov']),
    );

    await expect(service.findAuthenticationBindings()).resolves.toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          kind: 'CERTIFICATE',
          username: 'ivanov',
          status: 'VALID',
          userExists: false,
          lastSuspendedAt: new Date('2026-03-01T10:00:00Z'),
          lastRestoredAt: new Date('2026-03-01T11:00:00Z'),
        }),
        expect.objectContaining({
          kind: 'TOKEN',
          username: 'petrov',
          serialNumber: '985947052',
          status: 'VALID',
          userExists: true,
        }),
      ]),
    );
    expect(tokenRepository.find).toHaveBeenCalledWith({
      order: { createdAt: 'DESC' },
    });
  });

  it('returns one current binding per authentication method', async () => {
    jest.spyOn(service, 'findAuthenticationBindings').mockResolvedValue([
      {
        id: 'certificate:OLD',
        kind: 'CERTIFICATE',
        username: 'ivanov',
        serialNumber: 'OLD',
        boundAt: new Date('2026-01-01T00:00:00Z'),
        endsAt: new Date('2026-02-01T00:00:00Z'),
        lastSuspendedAt: null,
        lastRestoredAt: null,
        status: 'REVOKED',
        userExists: false,
      },
      {
        id: 'certificate:ACTIVE',
        kind: 'CERTIFICATE',
        username: 'ivanov',
        serialNumber: 'ACTIVE',
        boundAt: new Date('2026-03-01T00:00:00Z'),
        endsAt: new Date('2027-03-01T00:00:00Z'),
        lastSuspendedAt: null,
        lastRestoredAt: null,
        status: 'VALID',
        userExists: true,
      },
      {
        id: 'token:CURRENT',
        kind: 'TOKEN',
        username: 'ivanov',
        serialNumber: 'CURRENT',
        boundAt: new Date('2026-04-01T00:00:00Z'),
        endsAt: new Date('2027-04-01T00:00:00Z'),
        lastSuspendedAt: null,
        lastRestoredAt: null,
        status: 'SUSPENDED',
        userExists: true,
      },
      {
        id: 'token:PENDING',
        kind: 'TOKEN',
        username: 'sidorov',
        serialNumber: 'PENDING',
        boundAt: new Date('2026-04-02T00:00:00Z'),
        endsAt: new Date('2027-04-02T00:00:00Z'),
        lastSuspendedAt: null,
        lastRestoredAt: null,
        status: 'PENDING',
        userExists: true,
      },
      {
        id: 'certificate:PETROV',
        kind: 'CERTIFICATE',
        username: 'petrov',
        serialNumber: 'PETROV',
        boundAt: new Date('2026-05-01T00:00:00Z'),
        endsAt: new Date('2027-05-01T00:00:00Z'),
        lastSuspendedAt: null,
        lastRestoredAt: null,
        status: 'VALID',
        userExists: true,
      },
    ]);

    await expect(service.findCurrentAuthenticationBindings()).resolves.toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: 'certificate:ACTIVE',
          username: 'ivanov',
        }),
        expect.objectContaining({
          id: 'token:CURRENT',
          username: 'ivanov',
        }),
        expect.objectContaining({
          id: 'certificate:PETROV',
          username: 'petrov',
        }),
      ]),
    );
    expect(
      (await service.findCurrentAuthenticationBindings()).some(
        (binding) => binding.id === 'certificate:OLD',
      ),
    ).toBe(false);
  });

  it('rejects revocation of an unknown serial number', async () => {
    await expect(
      service.revoke('DEADBEEF', {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          groups: ['admins'],
          role: 'user',
          canManageSystem: true,
        },
      }),
    ).rejects.toBeInstanceOf(NotFoundException);
    expect(dataSource.transaction).not.toHaveBeenCalled();
  });

  it('rejects certificate changes when the owner no longer exists', async () => {
    demoCertificates.listKnownCertificates.mockReturnValue([
      {
        sourceFilename: 'sidorov-cert.pem',
        serialNumber: 'SIDOROV01',
        commonName: 'sidorov',
        validFrom: new Date('2026-01-01T00:00:00Z'),
        validTo: new Date('2027-01-01T00:00:00Z'),
      },
    ]);
    ldapService.findExistingUsernames.mockResolvedValueOnce(new Set());

    await expect(
      service.revoke('SIDOROV01', {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          groups: ['admins'],
          role: 'user',
          canManageSystem: true,
        },
      }),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(dataSource.transaction).not.toHaveBeenCalled();
  });

  it('rejects software certificate issuance for a hardware-token owner', async () => {
    hardwareTokens.hasBoundTokenForOwner.mockResolvedValueOnce(true);

    await expect(service.assertIssuanceAllowed('ivanov')).rejects.toThrow(
      'Для пользователя уже зарегистрирован аппаратный токен',
    );
    expect(hardwareTokens.hasBoundTokenForOwner).toHaveBeenCalledWith('ivanov');
    expect(demoCertificates.hasBoundCertificateForUser).not.toHaveBeenCalled();
  });

  it('rechecks the binding immediately before publishing an issued certificate', async () => {
    demoCertificates.hasBoundCertificateForUser.mockResolvedValueOnce(true);

    await expect(
      service.registerIssuedPublicCertificate('Ivanov', 'not-a-certificate'),
    ).rejects.toThrow(
      'Для пользователя уже существует действующий программный сертификат',
    );
    expect(demoCertificates.hasBoundCertificateForUser).toHaveBeenCalledWith(
      'ivanov',
    );
    expect(
      (await service.findCurrentAuthenticationBindings()).map(
        (item) => item.id,
      ),
    ).not.toContain('token:PENDING');
  });

  it('does not restore an irreversibly revoked certificate', async () => {
    const find = jest.fn().mockResolvedValue([]);
    dataSource.getRepository.mockReturnValue({ find });
    const known = await service.findKnownDemoCertificates();
    const admin2 = known.find(
      (certificate) => certificate.commonName === 'admin2',
    );
    expect(admin2).toBeDefined();

    const repository = {
      findOneBy: jest.fn().mockResolvedValue({
        serialNumber: admin2!.serialNumber,
        commonName: 'admin2',
        active: true,
        lifecycleStatus: 'REVOKED',
      }),
    };
    dataSource.transaction.mockImplementation(
      (
        operation: (manager: {
          getRepository: () => typeof repository;
        }) => Promise<unknown>,
      ) => operation({ getRepository: () => repository }),
    );

    await expect(
      service.restore(admin2!.serialNumber, {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          groups: ['admins'],
          role: 'user',
          canManageSystem: true,
        },
      }),
    ).rejects.toBeInstanceOf(ConflictException);
  });

  it('temporarily suspends an active certificate', async () => {
    const find = jest.fn().mockResolvedValue([]);
    dataSource.getRepository.mockReturnValue({ find });
    const known = await service.findKnownDemoCertificates();
    const admin2 = known.find(
      (certificate) => certificate.commonName === 'admin2',
    );
    expect(admin2).toBeDefined();

    const repository = {
      findOneBy: jest.fn().mockResolvedValue(undefined),
      create: jest.fn((value: Record<string, unknown>) => value),
      save: jest.fn(
        (value: Record<string, unknown>): Promise<Record<string, unknown>> =>
          Promise.resolve(value),
      ),
    };
    dataSource.transaction.mockImplementation(
      (
        operation: (manager: {
          getRepository: () => typeof repository;
        }) => Promise<unknown>,
      ) => operation({ getRepository: () => repository }),
    );

    await expect(
      service.suspend(admin2!.serialNumber, {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          groups: ['admins'],
          role: 'user',
          canManageSystem: true,
        },
      }),
    ).resolves.toEqual(expect.objectContaining({ status: 'SUSPENDED' }));
    expect(repository.save).toHaveBeenCalledWith(
      expect.objectContaining({
        lifecycleStatus: 'SUSPENDED',
        active: true,
      }),
    );
    expect(accessSessions.closeUserSessions).toHaveBeenCalledWith('admin2');
    expect(
      trustedDeviceSessions.revokeUserCertificateSessions,
    ).toHaveBeenCalledWith('admin2', admin2!.serialNumber);
  });
});
