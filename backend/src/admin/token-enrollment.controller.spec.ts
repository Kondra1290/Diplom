import { TokenEnrollmentAdminController } from './token-enrollment.controller';

describe('TokenEnrollmentAdminController', () => {
  it('returns the shared enrollment queue to an administrator', async () => {
    const service = {
      listRequests: jest.fn().mockResolvedValue([]),
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'admin1',
        canManageSystem: true,
      }),
    };
    const controller = new TokenEnrollmentAdminController(
      service as never,
      ldapService as never,
      {} as never,
      {} as never,
    );

    await expect(
      controller.list('certificate-identity', 'PENDING_APPROVAL'),
    ).resolves.toEqual([]);

    expect(service.listRequests).toHaveBeenCalledWith('PENDING_APPROVAL');
  });

  it('downloads a no-store one-time enrollment script', async () => {
    const service = {
      issueEnrollmentTicket: jest.fn().mockResolvedValue({
        enrollment: { username: 'ivanov' },
      }),
    };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'admin1',
        canManageSystem: true,
      }),
    };
    const enrollmentScripts = {
      render: jest.fn().mockReturnValue('# generated script'),
    };
    const response = { setHeader: jest.fn() };
    const controller = new TokenEnrollmentAdminController(
      service as never,
      ldapService as never,
      {} as never,
      enrollmentScripts as never,
    );

    await expect(
      controller.downloadScript(
        'admin1',
        '127.0.0.1',
        '11111111-1111-4111-8111-111111111111',
        { deviceSerial: '985947052' },
        response as never,
      ),
    ).resolves.toBe('# generated script');
    expect(service.issueEnrollmentTicket).toHaveBeenCalledWith(
      '11111111-1111-4111-8111-111111111111',
      expect.objectContaining({
        actor: expect.objectContaining({ username: 'admin1' }),
        ipAddress: '127.0.0.1',
      }),
      '985947052',
    );
    expect(enrollmentScripts.render).toHaveBeenCalledWith(
      expect.objectContaining({ enrollment: { username: 'ivanov' } }),
      '985947052',
    );
    expect(response.setHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store, max-age=0',
    );
    expect(response.setHeader).toHaveBeenCalledWith(
      'Content-Type',
      'application/x-msdos-program',
    );
    expect(response.setHeader).toHaveBeenCalledWith(
      'Content-Disposition',
      'attachment; filename="token-enrollment-ivanov.cmd"',
    );
  });
});
