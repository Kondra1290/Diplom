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

@Controller('approver/access-approvals')
@UseGuards(ClientCertificateGuard)
export class AccessApprovalApproverController {
  constructor(
    private readonly approvals: AccessApprovalService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: AccessApprovalStatus,
  ) {
    await this.requireApprover(clientIdentity);
    return this.approvals.listForAdministrator(status);
  }

  @Post(':id/approve')
  async approve(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: AccessApprovalDecisionDto,
  ) {
    const approver = await this.requireApprover(clientIdentity);
    return this.approvals.decide(
      id,
      'APPROVED',
      approver,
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
    const approver = await this.requireApprover(clientIdentity);
    return this.approvals.decide(
      id,
      'REJECTED',
      approver,
      input.comment,
      ipAddress,
    );
  }

  private async requireApprover(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);

    if (!identity.canApproveAccess || identity.canManageSystem) {
      throw new ForbiddenException(
        'Решение по заявкам доступно только отдельной роли согласующего',
      );
    }

    return identity;
  }
}
