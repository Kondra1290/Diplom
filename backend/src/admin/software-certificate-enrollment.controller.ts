import {
  Body,
  Controller,
  ForbiddenException,
  Get,
  Ip,
  Param,
  ParseUUIDPipe,
  Post,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
import { createHash } from 'node:crypto';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, type LdapUserIdentity } from '../ldap/ldap.service';
import { CreateSoftwareCertificateEnrollmentDto } from './dto/software-certificate-enrollment.dto';
import { TokenEnrollmentDecisionDto } from './dto/token-enrollment.dto';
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

  @Post()
  async create(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() input: CreateSoftwareCertificateEnrollmentDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.request(input, { actor, ipAddress });
  }

  @Post(':id/download-script')
  async download(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Res({ passthrough: true }) response: Response,
  ): Promise<string> {
    const actor = await this.requireAdministrator(clientIdentity);
    this.scripts.assertAvailable();
    const ticket = await this.service.issueApproved(id, { actor, ipAddress });
    const installer = this.scripts.render(ticket);
    const checksum = createHash('sha256')
      .update(installer, 'utf8')
      .digest('hex')
      .toUpperCase();
    const linux = ticket.enrollment.trustedDevicePlatform === 'LINUX';
    const filename = `certificate-installation-${ticket.enrollment.username}.${linux ? 'sh' : 'cmd'}`;
    response.setHeader(
      'Content-Type',
      linux
        ? 'text/x-shellscript; charset=utf-8'
        : 'application/x-msdos-program',
    );
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="${filename}"`,
    );
    response.setHeader('Cache-Control', 'no-store, max-age=0');
    response.setHeader('Pragma', 'no-cache');
    response.setHeader('X-Package-SHA256', checksum);
    response.setHeader(
      'X-Installer-Platform',
      ticket.enrollment.trustedDevicePlatform,
    );
    return installer;
  }

  @Post(':id/cancel')
  async cancel(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.cancel(id, { actor, ipAddress });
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

@Controller('approver/software-certificate-enrollments')
@UseGuards(ClientCertificateGuard)
export class SoftwareCertificateEnrollmentApproverController {
  constructor(
    private readonly service: SoftwareCertificateEnrollmentService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(@ClientIdentity() clientIdentity: string) {
    await this.requireApprover(clientIdentity);
    return this.service.list();
  }

  @Post(':id/approve')
  async approve(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TokenEnrollmentDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.service.decide(id, 'APPROVED', input.comment, {
      actor,
      ipAddress,
    });
  }

  @Post(':id/reject')
  async reject(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TokenEnrollmentDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.service.decide(id, 'REJECTED', input.comment, {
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
        'Согласование программных сертификатов доступно отдельному согласующему',
      );
    }
    return identity;
  }
}
