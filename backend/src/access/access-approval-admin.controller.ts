import {
  Body,
  Controller,
  ForbiddenException,
  Get,
  Ip,
  Param,
  ParseUUIDPipe,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import type { AccessApprovalStatus } from './access-approval.entity';
import { AccessApprovalService } from './access-approval.service';
import { AccessApprovalDecisionDto } from './dto/access-approval-decision.dto';

@Controller('admin/access-approvals')
@UseGuards(ClientCertificateGuard)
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

  @Post(':id/approve')
  async approve(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: AccessApprovalDecisionDto,
  ) {
    const administrator = await this.requireAdministrator(clientIdentity);
    return this.approvals.decide(
      id,
      'APPROVED',
      administrator,
      input.comment,
      ipAddress,
    );
  }

  @Post(':id/reject')
  async reject(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: AccessApprovalDecisionDto,
  ) {
    const administrator = await this.requireAdministrator(clientIdentity);
    return this.approvals.decide(
      id,
      'REJECTED',
      administrator,
      input.comment,
      ipAddress,
    );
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
