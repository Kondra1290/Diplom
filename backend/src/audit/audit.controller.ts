import {
  Controller,
  ForbiddenException,
  Get,
  Header,
  Query,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService } from '../ldap/ldap.service';
import { AuditService } from './audit.service';
import { AuditQueryDto } from './dto/audit-query.dto';

@Controller('audit')
@UseGuards(ClientCertificateGuard)
export class AuditController {
  constructor(
    private readonly auditService: AuditService,
    private readonly ldapService: LdapService,
  ) {}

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
