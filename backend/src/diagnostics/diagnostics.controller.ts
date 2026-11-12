import {
  BadRequestException,
  Controller,
  ForbiddenException,
  Get,
  Param,
  Post,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService } from '../ldap/ldap.service';
import { DiagnosticsService } from './diagnostics.service';

@Controller('operations/diagnostics')
@UseGuards(ClientCertificateGuard)
export class DiagnosticsController {
  constructor(
    private readonly diagnostics: DiagnosticsService,
    private readonly ldap: LdapService,
  ) {}

  @Get()
  async summary(@ClientIdentity() clientIdentity: string) {
    await this.requireOperator(clientIdentity);
    return this.diagnostics.summary();
  }

  @Post('refresh')
  async refresh(@ClientIdentity() clientIdentity: string) {
    await this.requireOperator(clientIdentity);
    return this.diagnostics.summary(true);
  }

  @Post('resources/:code/check')
  async checkResource(
    @ClientIdentity() clientIdentity: string,
    @Param('code') code: string,
  ) {
    await this.requireOperator(clientIdentity);
    if (!/^[a-z0-9][a-z0-9._-]{1,127}$/.test(code)) {
      throw new BadRequestException('Некорректный код ресурса');
    }
    return this.diagnostics.refreshResource(code);
  }

  private async requireOperator(clientIdentity: string): Promise<void> {
    const identity = await this.ldap.findIdentity(clientIdentity);
    if (!identity.canManageSystem && !identity.canApproveAccess) {
      throw new ForbiddenException(
        'Подробная диагностика доступна администраторам и согласующим',
      );
    }
  }
}
