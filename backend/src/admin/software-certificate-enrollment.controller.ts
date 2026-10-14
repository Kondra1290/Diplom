import {
  Body,
  Controller,
  ForbiddenException,
  Get,
  Ip,
  Post,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, type LdapUserIdentity } from '../ldap/ldap.service';
import { CreateSoftwareCertificateEnrollmentDto } from './dto/software-certificate-enrollment.dto';
import { SoftwareCertificateEnrollmentScriptService } from './software-certificate-enrollment-script.service';
import { SoftwareCertificateEnrollmentService } from './software-certificate-enrollment.service';

@Controller('admin/software-certificate-enrollments')
@UseGuards(ClientCertificateGuard)
export class SoftwareCertificateEnrollmentController {
  constructor(
    private readonly service: SoftwareCertificateEnrollmentService,
    private readonly scripts: SoftwareCertificateEnrollmentScriptService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.service.list();
  }

  @Post('download-script')
  async download(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() input: CreateSoftwareCertificateEnrollmentDto,
    @Res({ passthrough: true }) response: Response,
  ): Promise<string> {
    const actor = await this.requireAdministrator(clientIdentity);
    const ticket = await this.service.create(input, { actor, ipAddress });
    response.setHeader('Content-Type', 'application/x-msdos-program');
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="certificate-installation-${ticket.enrollment.username}.cmd"`,
    );
    response.setHeader('Cache-Control', 'no-store, max-age=0');
    response.setHeader('Pragma', 'no-cache');
    return this.scripts.render(ticket);
  }

  private async requireAdministrator(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Автоматическая установка сертификатов доступна только администраторам системы',
      );
    }
    return identity;
  }
}
