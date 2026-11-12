import { UserCertificateSelectionService } from './user-certificate-selection.service';

describe('UserCertificateSelectionService', () => {
  const future = new Date(Date.now() + 60_000);
  const past = new Date(Date.now() - 60_000);

  function createService({
    tokens = [],
    demos = [],
    revoked = [],
    testing = [],
  }: {
    tokens?: object[];
    demos?: object[];
    revoked?: string[];
    testing?: string[];
  }) {
    return new UserCertificateSelectionService(
      { find: jest.fn().mockResolvedValue(tokens) } as never,
      { listKnownCertificates: jest.fn().mockReturnValue(demos) } as never,
      {
        isRevoked: jest.fn((serial: string) =>
          Promise.resolve(revoked.includes(serial)),
        ),
      } as never,
      { listAllowedSerials: jest.fn().mockReturnValue(testing) } as never,
    );
  }

  it('returns active hardware tokens and excludes replaced or suspended tokens', async () => {
    const service = createService({
      tokens: [
        {
          ownerUsername: 'ivanov',
          certificateSerial: 'AA:01',
          certificateNotAfter: future,
          status: 'ACTIVE',
        },
        {
          ownerUsername: 'petrov',
          certificateSerial: 'BB02',
          certificateNotAfter: future,
          status: 'SUSPENDED',
        },
      ],
    });

    await expect(service.listAllowedSerials()).resolves.toEqual(['AA01']);
  });

  it('keeps only the newest usable demo certificate for each user', async () => {
    const service = createService({
      demos: [
        {
          commonName: 'petrov',
          serialNumber: 'AA01',
          validFrom: new Date(Date.now() - 120_000),
          validTo: future,
        },
        {
          commonName: 'petrov',
          serialNumber: 'AA02',
          validFrom: new Date(Date.now() - 30_000),
          validTo: future,
        },
        {
          commonName: 'ivanov',
          serialNumber: 'BB01',
          validFrom: past,
          validTo: future,
        },
      ],
      revoked: ['BB01'],
    });

    await expect(service.listAllowedSerials()).resolves.toEqual(['AA02']);
  });

  it('does not offer a software certificate while its owner has a bound token', async () => {
    const service = createService({
      tokens: [
        {
          ownerUsername: 'petrov',
          certificateSerial: 'CC01',
          certificateNotAfter: future,
          status: 'SUSPENDED',
        },
      ],
      demos: [
        {
          commonName: 'petrov',
          serialNumber: 'AA01',
          validFrom: past,
          validTo: future,
        },
      ],
    });

    await expect(service.listAllowedSerials()).resolves.toEqual([]);
  });

  it('allows one hidden testing certificate alongside a bound token', async () => {
    const service = createService({
      tokens: [
        {
          ownerUsername: 'admin1',
          certificateSerial: 'HARDWARE01',
          certificateNotAfter: future,
          status: 'ACTIVE',
        },
      ],
      testing: ['TEST01'],
    });

    await expect(service.listAllowedSerials()).resolves.toEqual([
      'HARDWARE01',
      'TEST01',
    ]);
  });
});
