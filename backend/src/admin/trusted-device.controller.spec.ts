import { ForbiddenException } from '@nestjs/common';

import { TrustedDeviceApproverController } from './trusted-device.controller';

describe('TrustedDeviceApproverController', () => {
  it('returns the trusted-device registry to an independent approver', async () => {
    const service = { list: jest.fn().mockResolvedValue([{ id: 'device-1' }]) };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'approver1',
        canApproveAccess: true,
        canManageSystem: false,
      }),
    };
    const controller = new TrustedDeviceApproverController(
      service as never,
      ldapService as never,
      {} as never,
      {} as never,
    );

    await expect(controller.list('approver1')).resolves.toEqual([
      { id: 'device-1' },
    ]);
    expect(service.list).toHaveBeenCalledTimes(1);
  });

  it('does not expose the approver route to an administrator', async () => {
    const service = { list: jest.fn() };
    const ldapService = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'admin1',
        canApproveAccess: true,
        canManageSystem: true,
      }),
    };
    const controller = new TrustedDeviceApproverController(
      service as never,
      ldapService as never,
      {} as never,
      {} as never,
    );

    await expect(controller.list('admin1')).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(service.list).not.toHaveBeenCalled();
  });
});
