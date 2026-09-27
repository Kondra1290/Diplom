import {
  Controller,
  ForbiddenException,
  Get,
  Header,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { AdministratorStationGuard } from '../auth/administrator-station.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService } from '../ldap/ldap.service';
import { AuditService } from './audit.service';
import { AuditCheckpointService } from './audit-checkpoint.service';
import { AuditQueryDto } from './dto/audit-query.dto';

@Controller('audit')
@UseGuards(ClientCertificateGuard, AdministratorStationGuard)
export class AuditController {
  constructor(
    private readonly auditService: AuditService,
    private readonly checkpointService: AuditCheckpointService,
    private readonly ldapService: LdapService,
  ) {}

  @Get('checkpoint')
  async checkpointStatus(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.checkpointService.status();
  }

  @Post('checkpoint')
  async sendCheckpoint(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.checkpointService.createAndSend(true);
  }

  @Get('export')
  @Header('Content-Type', 'text/csv; charset=utf-8')
  @Header('Content-Disposition', 'attachment; filename="audit.csv"')
  async export(
    @ClientIdentity() clientIdentity: string,
    @Query() query: AuditQueryDto,
  ): Promise<string> {
    await this.requireAdministrator(clientIdentity);

    return this.auditService.exportCsv(query);
  }

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query() query: AuditQueryDto,
  ) {
    await this.requireAdministrator(clientIdentity);

    return this.auditService.findRecent(query);
  }

  private async requireAdministrator(clientIdentity: string): Promise<void> {
    const identity = await this.ldapService.findIdentity(clientIdentity);

    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Журнал аудита доступен только администраторам системы',
      );
    }
  }
}
