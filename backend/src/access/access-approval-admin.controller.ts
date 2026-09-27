import {
  Controller,
  ForbiddenException,
  Get,
  Query,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { AdministratorStationGuard } from '../auth/administrator-station.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import type { AccessApprovalStatus } from './access-approval.entity';
import { AccessApprovalService } from './access-approval.service';

@Controller('admin/access-approvals')
@UseGuards(ClientCertificateGuard, AdministratorStationGuard)
export class AccessApprovalAdminController {
  constructor(
    private readonly approvals: AccessApprovalService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: AccessApprovalStatus,
  ) {
    await this.requireAdministrator(clientIdentity);
    return this.approvals.listForAdministrator(status);
  }

  private async requireAdministrator(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Согласование доступно только администраторам системы',
      );
    }
    return identity;
  }
}
