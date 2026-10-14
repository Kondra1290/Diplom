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
import {
  DecideResourcePolicyChangeDto,
  RequestResourcePolicyChangeDto,
} from './dto/resource-policy-change.dto';
import type { ResourcePolicyChangeStatus } from './resource-policy-change.entity';
import { ResourcePolicyChangeService } from './resource-policy-change.service';

@Controller('admin/resource-policy-changes')
@UseGuards(ClientCertificateGuard)
export class ResourcePolicyChangeAdminController {
  constructor(
    private readonly changes: ResourcePolicyChangeService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: ResourcePolicyChangeStatus,
  ) {
    await this.requireAdministrator(clientIdentity);
    return this.changes.list(status);
  }

  @Post(':resourceCode')
  async request(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('resourceCode') resourceCode: string,
    @Body() input: RequestResourcePolicyChangeDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.changes.request(
      resourceCode,
      input.approvalRequired,
      input.justification,
      { actor, ipAddress },
    );
  }

  @Post(':id/cancel')
  async cancel(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe({ version: '4' })) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.changes.cancel(id, { actor, ipAddress });
  }

  private async requireAdministrator(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canManageSystem) {
      throw new ForbiddenException('Доступно только администратору системы');
    }
    return identity;
  }
}

@Controller('approver/resource-policy-changes')
@UseGuards(ClientCertificateGuard)
export class ResourcePolicyChangeApproverController {
  constructor(
    private readonly changes: ResourcePolicyChangeService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: ResourcePolicyChangeStatus,
  ) {
    await this.requireApprover(clientIdentity);
    return this.changes.list(status);
  }

  @Post(':id/approve')
  async approve(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe({ version: '4' })) id: string,
    @Body() input: DecideResourcePolicyChangeDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.changes.decide(id, 'APPROVED', input.comment, {
      actor,
      ipAddress,
    });
  }

  @Post(':id/reject')
  async reject(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe({ version: '4' })) id: string,
    @Body() input: DecideResourcePolicyChangeDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.changes.decide(id, 'REJECTED', input.comment, {
      actor,
      ipAddress,
    });
  }

  private async requireApprover(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canApproveAccess || identity.canManageSystem) {
      throw new ForbiddenException(
        'Доступно только отдельной роли согласующего',
      );
    }
    return identity;
  }
}
