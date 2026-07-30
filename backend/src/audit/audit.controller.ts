import {
  Controller,
  ForbiddenException,
  Get,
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

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query() query: AuditQueryDto,
  ) {
    const identity = await this.ldapService.findIdentity(clientIdentity);

    if (identity.role !== 'admin') {
      throw new ForbiddenException(
        'Журнал аудита доступен только администраторам',
      );
    }

    return this.auditService.findRecent(query.limit);
  }
}
