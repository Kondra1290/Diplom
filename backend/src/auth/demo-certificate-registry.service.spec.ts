import {
  DemoCertificateRegistryService,
  isExcludedFromSoftwareCertificateRegistry,
} from './demo-certificate-registry.service';

describe('DemoCertificateRegistryService', () => {
  const certificate = {
    sourceFilename: 'ivanov-cert.pem',
    serialNumber: 'AA01',
    commonName: 'ivanov',
    validFrom: new Date(Date.now() - 60_000),
    validTo: new Date(Date.now() + 60_000),
  };

  function createService(records: object[] = []) {
    const repository = {
      find: jest.fn().mockResolvedValue(records),
    };
    const service = new DemoCertificateRegistryService(repository as never);
    jest.spyOn(service, 'listKnownCertificates').mockReturnValue([certificate]);
    return { service, repository };
  }

  it('does not hide a software certificate for the protected administrator', () => {
    expect(
      isExcludedFromSoftwareCertificateRegistry(
        {
          sourceFilename: 'admin1-software-cert.pem',
          serialNumber: 'SOFTWARE01',
          commonName: 'admin1',
        },
        {
          ADMIN_HARDWARE_CERTIFICATE_REQUIRED: 'true',
          ADMIN_HARDWARE_USERNAME: 'admin1',
          ADMIN_HARDWARE_CERTIFICATE_SERIALS: 'HARDWARE01',
        },
      ),
    ).toBe(false);
  });

  it('keeps the configured hardware certificate outside the software registry', () => {
    expect(
      isExcludedFromSoftwareCertificateRegistry(
        {
          sourceFilename: 'admin1-cert.pem',
          serialNumber: 'HARDWARE01',
          commonName: 'admin1',
        },
        {
          ADMIN_HARDWARE_CERTIFICATE_REQUIRED: 'true',
          ADMIN_HARDWARE_USERNAME: 'admin1',
          ADMIN_HARDWARE_CERTIFICATE_SERIALS: 'HARDWARE01',
        },
      ),
    ).toBe(true);
  });

  it('treats an active software certificate as bound to its URI SAN user', async () => {
    const { service } = createService();

    await expect(service.hasBoundCertificateForUser('IVANOV')).resolves.toBe(
      true,
    );
  });

  it('keeps a suspended software certificate bound', async () => {
    const { service } = createService([
      {
        serialNumber: 'AA01',
        active: true,
        lifecycleStatus: 'SUSPENDED',
      },
    ]);

    await expect(service.hasBoundCertificateForUser('ivanov')).resolves.toBe(
      true,
    );
  });

  it('releases the binding after irreversible local revocation', async () => {
    const { service } = createService([
      {
        serialNumber: 'AA01',
        active: true,
        lifecycleStatus: 'REVOKED',
      },
    ]);

    await expect(service.hasBoundCertificateForUser('ivanov')).resolves.toBe(
      false,
    );
  });

  it('does not treat an expired software certificate as bound', async () => {
    const { service, repository } = createService();
    jest
      .spyOn(service, 'listKnownCertificates')
      .mockReturnValue([{ ...certificate, validTo: new Date(Date.now() - 1) }]);

    await expect(service.hasBoundCertificateForUser('ivanov')).resolves.toBe(
      false,
    );
    expect(repository.find).not.toHaveBeenCalled();
  });
});
