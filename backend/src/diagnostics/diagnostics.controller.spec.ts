import { ForbiddenException } from '@nestjs/common';

import { DiagnosticsController } from './diagnostics.controller';

describe('DiagnosticsController', () => {
  const summary = {
    status: 'HEALTHY',
    checkedAt: '2026-10-22T00:00:00.000Z',
    components: [],
    resources: [],
  };

  it.each([
    ['administrator', true, false],
    ['approver', false, true],
  ])('shows identical details to an %s', async (_, canManage, canApprove) => {
    const diagnostics = { summary: jest.fn().mockResolvedValue(summary) };
    const ldap = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'operator',
        canManageSystem: canManage,
        canApproveAccess: canApprove,
      }),
    };
    const controller = new DiagnosticsController(
      diagnostics as never,
      ldap as never,
    );

    await expect(controller.summary('operator')).resolves.toEqual(summary);
    expect(diagnostics.summary).toHaveBeenCalledWith();
  });

  it('rejects an ordinary user', async () => {
    const diagnostics = { summary: jest.fn() };
    const ldap = {
      findIdentity: jest.fn().mockResolvedValue({
        username: 'user1',
        canManageSystem: false,
        canApproveAccess: false,
      }),
    };
    const controller = new DiagnosticsController(
      diagnostics as never,
      ldap as never,
    );

    await expect(controller.summary('user1')).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(diagnostics.summary).not.toHaveBeenCalled();
  });
});
