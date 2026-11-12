import {
  BadRequestException,
  Body,
  Controller,
  ForbiddenException,
  Get,
  GoneException,
  Ip,
  Param,
  ParseUUIDPipe,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import {
  ClientCertificateSerialNumber,
  ClientIdentity,
} from '../auth/client-identity.decorator';
import { normalizeCertificateSerialNumber } from '../auth/certificate-serial';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { DemoCertificateAdministrationService } from './certificate-administration.service';
import type { ClientCertificateActionRequestStatus } from './client-certificate-action-request.entity';
import { ClientCertificateActionRequestService } from './client-certificate-action-request.service';
import { RestoreClientCertificateDto } from './dto/restore-client-certificate.dto';
import { RevokeClientCertificateDto } from './dto/revoke-client-certificate.dto';
import { TokenEnrollmentDecisionDto } from './dto/token-enrollment.dto';

@Controller('admin/demo-client-certificates')
@UseGuards(ClientCertificateGuard)
export class CertificateAdministrationController {
  constructor(
    private readonly administrationService: DemoCertificateAdministrationService,
    private readonly certificateActions: ClientCertificateActionRequestService,
    private readonly ldapService: LdapService,
  ) {}

  @Get('action-requests')
  async listActionRequests(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: ClientCertificateActionRequestStatus,
  ) {
    await this.requireAdministrator(clientIdentity);
    return this.certificateActions.list(status);
  }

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

    return this.certificateActions.request(serialNumber, 'REVOKE', {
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

    return this.certificateActions.request(serialNumber, 'SUSPEND', {
      actor,
      ipAddress,
    });
  }

  @Post('action-requests/:id/cancel')
  async cancelActionRequest(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.certificateActions.cancel(id, { actor, ipAddress });
  }

  @Post('restore')
  async restore(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() body: RestoreClientCertificateDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.certificateActions.request(body.serialNumber, 'RESTORE', {
      actor,
      ipAddress,
    });
  }

  @Post('issue')
  async issue(@ClientIdentity() clientIdentity: string): Promise<never> {
    await this.requireAdministrator(clientIdentity);
    throw new GoneException(
      'Переносимый выпуск PFX отключён. Используйте одноразовый выпуск TPM-сертификата на выбранном доверенном рабочем месте.',
    );
  }

  private async requireAdministrator(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);

    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Управление программными сертификатами доступно только администраторам системы',
      );
    }

    return identity;
  }
}

@Controller('approver/demo-client-certificates')
@UseGuards(ClientCertificateGuard)
export class CertificateActionApproverController {
  constructor(
    private readonly certificateActions: ClientCertificateActionRequestService,
    private readonly ldapService: LdapService,
  ) {}

  @Get('action-requests')
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: ClientCertificateActionRequestStatus,
  ) {
    await this.requireApprover(clientIdentity);
    return this.certificateActions.list(status);
  }

  @Post('action-requests/:id/approve')
  async approve(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TokenEnrollmentDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.certificateActions.decide(id, 'APPROVED', input.comment, {
      actor,
      ipAddress,
    });
  }

  @Post('action-requests/:id/reject')
  async reject(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TokenEnrollmentDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.certificateActions.decide(id, 'REJECTED', input.comment, {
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
        'Решение по изменению сертификатов доступно отдельному согласующему',
      );
    }
    return identity;
  }
}
