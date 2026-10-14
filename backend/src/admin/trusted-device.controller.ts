import {
  Body,
  Controller,
  ForbiddenException,
  Get,
  Ip,
  Param,
  ParseUUIDPipe,
  Post,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import {
  ActivateTrustedDeviceDto,
  IssueTrustedDeviceCertificateDto,
} from './dto/trusted-device.dto';
import { TrustedDeviceService } from './trusted-device.service';

@Controller('admin/trusted-devices')
@UseGuards(ClientCertificateGuard)
export class TrustedDeviceController {
  constructor(
    private readonly service: TrustedDeviceService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.service.list();
  }

  @Post('issue')
  async issue(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() input: IssueTrustedDeviceCertificateDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.issueCertificate(input, { actor, ipAddress });
  }

  @Post(':id/activate')
  async activate(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: ActivateTrustedDeviceDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.activate(id, input, { actor, ipAddress });
  }

  @Post(':id/proof-challenge')
  async renewProofChallenge(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.renewProofChallenge(id, { actor, ipAddress });
  }

  private async requireAdministrator(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Управление доверенными устройствами доступно только администраторам системы',
      );
    }
    return identity;
  }
}

@Controller('approver/trusted-devices')
@UseGuards(ClientCertificateGuard)
export class TrustedDeviceApproverController {
  constructor(
    private readonly service: TrustedDeviceService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(@ClientIdentity() clientIdentity: string) {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canApproveAccess || identity.canManageSystem) {
      throw new ForbiddenException(
        'Просмотр доверенных устройств доступен отдельному согласующему',
      );
    }
    return this.service.list();
  }
}
