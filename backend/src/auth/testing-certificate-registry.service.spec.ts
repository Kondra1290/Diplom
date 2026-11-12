import { X509Certificate } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';

import { TestingCertificateRegistryService } from './testing-certificate-registry.service';

jest.mock('node:fs', () => ({
  existsSync: jest.fn(),
  readdirSync: jest.fn(),
  readFileSync: jest.fn(),
}));

jest.mock('node:crypto', () => ({
  X509Certificate: jest.fn(),
}));

describe('TestingCertificateRegistryService', () => {
  const exists = existsSync as jest.MockedFunction<typeof existsSync>;
  const readdir = readdirSync as jest.MockedFunction<typeof readdirSync>;
  const readFile = readFileSync as jest.MockedFunction<typeof readFileSync>;
  const x509 = X509Certificate as unknown as jest.Mock;

  beforeEach(() => {
    jest.resetAllMocks();
  });

  it('keeps testing certificates in a dedicated hidden directory', () => {
    exists.mockReturnValue(true);
    readdir.mockReturnValue([
      {
        name: 'admin1-testing-cert.pem',
        isFile: () => true,
      },
    ] as never);
    readFile.mockImplementation((path) =>
      Buffer.from(String(path).endsWith('testing-ca-cert.pem') ? 'ca' : 'cert'),
    );
    x509.mockImplementation((input: Buffer) =>
      input.toString() === 'ca'
        ? { publicKey: 'testing-ca-key' }
        : ({
            subject: 'CN=pam-testing-client\nOU=testing',
            subjectAltName: 'URI:urn:pam:user:admin1',
            serialNumber: 'AA:01',
            validFrom: new Date(Date.now() - 60_000).toISOString(),
            validTo: new Date(Date.now() + 60_000).toISOString(),
            keyUsage: ['1.3.6.1.5.5.7.3.2'],
            verify: (key: string) => key === 'testing-ca-key',
          } as never),
    );

    const service = new TestingCertificateRegistryService();

    expect(service.listKnownCertificates()).toEqual([
      expect.objectContaining({
        sourceFilename: 'admin1-testing-cert.pem',
        commonName: 'admin1',
        serialNumber: 'AA01',
      }),
    ]);
    expect(service.isAllowed('ADMIN1', 'AA:01')).toBe(true);
  });

  it('returns an empty list when the testing directory does not exist', () => {
    exists.mockReturnValue(false);

    expect(
      new TestingCertificateRegistryService().listKnownCertificates(),
    ).toEqual([]);
  });
});
