import {
  BadRequestException,
  Body,
  Controller,
  ForbiddenException,
  Get,
  Ip,
  Post,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import {
  ClientCertificateSerialNumber,
  ClientIdentity,
} from '../auth/client-identity.decorator';
import { normalizeCertificateSerialNumber } from '../auth/certificate-revocation.service';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { CertificateAdministrationService } from './certificate-administration.service';
import { RestoreClientCertificateDto } from './dto/restore-client-certificate.dto';
import { RevokeClientCertificateDto } from './dto/revoke-client-certificate.dto';

@Controller('admin/client-certificates')
@UseGuards(ClientCertificateGuard)
export class CertificateAdministrationController {
  constructor(
    private readonly administrationService: CertificateAdministrationService,
    private readonly ldapService: LdapService,
  ) {}

  @Get('revocations')
  async list(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.findKnownCertificates();
  }

  @Get()
  async listKnown(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.findKnownCertificates();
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

  private async requireAdministrator(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);

    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Управление сертификатами доступно только администраторам системы',
      );
    }

    return identity;
  }
}
