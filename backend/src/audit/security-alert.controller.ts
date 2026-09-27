import {
  Controller,
  ForbiddenException,
  Get,
  Param,
  ParseUUIDPipe,
  Post,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { AdministratorStationGuard } from '../auth/administrator-station.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService } from '../ldap/ldap.service';
import { SecurityAlertService } from './security-alert.service';

@Controller('admin/security-alerts')
@UseGuards(ClientCertificateGuard, AdministratorStationGuard)
export class SecurityAlertController {
  constructor(
    private readonly alerts: SecurityAlertService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.alerts.list();
  }

  @Post(':id/acknowledge')
  async acknowledge(
    @ClientIdentity() clientIdentity: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const identity = await this.requireAdministrator(clientIdentity);
    return this.alerts.acknowledge(id, identity.username);
  }

  private async requireAdministrator(clientIdentity: string) {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Оповещения доступны только администратору системы',
      );
    }
    return identity;
  }
}
