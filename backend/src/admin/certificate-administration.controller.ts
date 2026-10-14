import {
  BadRequestException,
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
import {
  ClientCertificateSerialNumber,
  ClientIdentity,
} from '../auth/client-identity.decorator';
import { normalizeCertificateSerialNumber } from '../auth/certificate-serial';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { DemoCertificateAdministrationService } from './certificate-administration.service';
import { IssueClientCertificateDto } from './dto/issue-client-certificate.dto';
import { RestoreClientCertificateDto } from './dto/restore-client-certificate.dto';
import { RevokeClientCertificateDto } from './dto/revoke-client-certificate.dto';

@Controller('admin/demo-client-certificates')
@UseGuards(ClientCertificateGuard)
export class CertificateAdministrationController {
  constructor(
    private readonly administrationService: DemoCertificateAdministrationService,
    private readonly ldapService: LdapService,
  ) {}

  @Get('revocations')
  async list(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.findKnownDemoCertificates();
  }

  @Get('bindings')
  async listBindings(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.findAuthenticationBindings();
  }

  @Get('bindings/current')
  async listCurrentBindings(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.findCurrentAuthenticationBindings();
  }

  @Get()
  async listKnown(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.findKnownDemoCertificates();
  }

  @Post('revoke')
  async revoke(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() currentSerialNumber: string,
    @Ip() ipAddress: string,
    @Body() body: RevokeClientCertificateDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    const serialNumber = normalizeCertificateSerialNumber(body.serialNumber);

    if (
      serialNumber === normalizeCertificateSerialNumber(currentSerialNumber)
    ) {
      throw new BadRequestException(
        'Нельзя отозвать сертификат текущей административной сессии',
      );
    }

    return this.administrationService.revoke(serialNumber, {
      actor,
      ipAddress,
    });
  }

  @Post('suspend')
  async suspend(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() currentSerialNumber: string,
    @Ip() ipAddress: string,
    @Body() body: RevokeClientCertificateDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    const serialNumber = normalizeCertificateSerialNumber(body.serialNumber);

    if (
      serialNumber === normalizeCertificateSerialNumber(currentSerialNumber)
    ) {
      throw new BadRequestException(
        'Нельзя приостановить сертификат текущей административной сессии',
      );
    }

    return this.administrationService.suspend(serialNumber, {
      actor,
      ipAddress,
    });
  }

  @Post('restore')
  async restore(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() body: RestoreClientCertificateDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);

    return this.administrationService.restore(body.serialNumber, {
      actor,
      ipAddress,
    });
  }

  @Post('issue')
  async issue(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() body: IssueClientCertificateDto,
    @Res() response: Response,
  ): Promise<void> {
    const actor = await this.requireAdministrator(clientIdentity);
    const username = body.username.trim().toLowerCase();

    await this.ldapService.findIdentity(username);

    try {
      const issued = await this.administrationService.issue(
        username,
        body.pfxPassword,
        body.validityDays,
        { actor, ipAddress },
      );

      response.setHeader('Content-Type', 'application/x-pkcs12');
      response.setHeader(
        'Content-Disposition',
        `attachment; filename="${issued.filename}"`,
      );
      response.setHeader('X-Certificate-Serial-Number', issued.serialNumber);
      response.setHeader('Cache-Control', 'no-store');
      response.send(issued.pfx);
    } finally {
      body.pfxPassword = '';
    }
  }

  private async requireAdministrator(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);

    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Управление демонстрационными сертификатами доступно только администраторам системы',
      );
    }

    return identity;
  }
}
