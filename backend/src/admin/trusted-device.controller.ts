import {
  Body,
  Controller,
  ForbiddenException,
  Get,
  Ip,
  Param,
  ParseUUIDPipe,
  Post,
  Query,
  Res,
  StreamableFile,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import {
  ActivateTrustedDeviceDto,
  IssueTrustedDeviceCertificateDto,
  IssueLocalAgentServerCertificateDto,
  CreateTrustedDeviceEnrollmentRequestDto,
  TrustedDeviceDeletionDecisionDto,
  TrustedDeviceEnrollmentDecisionDto,
} from './dto/trusted-device.dto';
import type { TrustedDeviceDeletionRequestStatus } from './trusted-device-deletion-request.entity';
import { TrustedDeviceDeletionRequestService } from './trusted-device-deletion-request.service';
import type { TrustedDeviceEnrollmentRequestStatus } from './trusted-device-enrollment-request.entity';
import { TrustedDeviceEnrollmentRequestService } from './trusted-device-enrollment-request.service';
import { TrustedDeviceService } from './trusted-device.service';

@Controller('admin/trusted-devices')
@UseGuards(ClientCertificateGuard)
export class TrustedDeviceController {
  constructor(
    private readonly service: TrustedDeviceService,
    private readonly ldapService: LdapService,
    private readonly enrollmentRequests: TrustedDeviceEnrollmentRequestService,
    private readonly deletions: TrustedDeviceDeletionRequestService,
  ) {}

  @Get('enrollment-requests')
  async listEnrollmentRequests(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: TrustedDeviceEnrollmentRequestStatus,
  ) {
    await this.requireAdministrator(clientIdentity);
    return this.enrollmentRequests.list(status);
  }

  @Post('enrollment-requests')
  async createEnrollmentRequest(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() input: CreateTrustedDeviceEnrollmentRequestDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.enrollmentRequests.create(input, { actor, ipAddress });
  }

  @Post('enrollment-requests/:id/cancel')
  async cancelEnrollmentRequest(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.enrollmentRequests.cancel(id, { actor, ipAddress });
  }

  @Post('enrollment-requests/:id/download-package')
  async downloadEnrollmentPackage(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Res({ passthrough: true }) response: Response,
  ): Promise<StreamableFile> {
    const actor = await this.requireAdministrator(clientIdentity);
    const bundle = await this.enrollmentRequests.issuePackage(id, {
      actor,
      ipAddress,
    });
    response.setHeader('X-Package-SHA256', bundle.sha256);
    response.setHeader('Cache-Control', 'no-store');
    return new StreamableFile(bundle.buffer, {
      type: 'application/octet-stream',
      disposition: `attachment; filename="${bundle.filename}"`,
      length: bundle.buffer.length,
    });
  }

  @Get()
  async list(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.service.list();
  }

  @Get('deletion-requests')
  async listDeletionRequests(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: TrustedDeviceDeletionRequestStatus,
  ) {
    await this.requireAdministrator(clientIdentity);
    return this.deletions.list(status);
  }

  @Post(':id/request-deletion')
  async requestDeletion(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.deletions.request(id, { actor, ipAddress });
  }

  @Post('deletion-requests/:id/cancel')
  async cancelDeletion(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.deletions.cancel(id, { actor, ipAddress });
  }

  @Post('issue')
  async issue(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() input: IssueTrustedDeviceCertificateDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    await this.service.assertInitialBootstrapIssuanceAllowed();
    return this.service.issueCertificate(input, { actor, ipAddress });
  }

  @Post(':id/activate')
  async activate(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: ActivateTrustedDeviceDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    await this.service.assertInitialBootstrapActivationAllowed(id);
    return this.service.activate(id, input, { actor, ipAddress });
  }

  @Post(':id/local-agent-certificate')
  async issueLocalAgentCertificate(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: IssueLocalAgentServerCertificateDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.issueLocalAgentCertificateForDevice(
      id,
      input.csrPem,
      input.validityDays,
      { actor, ipAddress },
    );
  }

  @Post(':id/proof-challenge')
  async renewProofChallenge(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.renewProofChallenge(id, { actor, ipAddress });
  }

  private async requireAdministrator(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Управление доверенными устройствами доступно только администраторам системы',
      );
    }
    return identity;
  }
}

@Controller('approver/trusted-devices')
@UseGuards(ClientCertificateGuard)
export class TrustedDeviceApproverController {
  constructor(
    private readonly service: TrustedDeviceService,
    private readonly ldapService: LdapService,
    private readonly deletions: TrustedDeviceDeletionRequestService,
    private readonly enrollmentRequests: TrustedDeviceEnrollmentRequestService,
  ) {}

  @Get('enrollment-requests')
  async listEnrollmentRequests(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: TrustedDeviceEnrollmentRequestStatus,
  ) {
    await this.requireApprover(clientIdentity);
    return this.enrollmentRequests.list(status);
  }

  @Post('enrollment-requests/:id/approve')
  async approveEnrollmentRequest(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TrustedDeviceEnrollmentDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.enrollmentRequests.decide(id, 'APPROVED', input.comment, {
      actor,
      ipAddress,
    });
  }

  @Post('enrollment-requests/:id/reject')
  async rejectEnrollmentRequest(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TrustedDeviceEnrollmentDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.enrollmentRequests.decide(id, 'REJECTED', input.comment, {
      actor,
      ipAddress,
    });
  }

  @Get()
  async list(@ClientIdentity() clientIdentity: string) {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canApproveAccess || identity.canManageSystem) {
      throw new ForbiddenException(
        'Просмотр доверенных устройств доступен отдельному согласующему',
      );
    }
    return this.service.list();
  }

  @Get('deletion-requests')
  async listDeletionRequests(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: TrustedDeviceDeletionRequestStatus,
  ) {
    await this.requireApprover(clientIdentity);
    return this.deletions.list(status);
  }

  @Post('deletion-requests/:id/approve')
  async approveDeletion(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TrustedDeviceDeletionDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.deletions.decide(id, 'APPROVED', input.comment, {
      actor,
      ipAddress,
    });
  }

  @Post('deletion-requests/:id/reject')
  async rejectDeletion(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TrustedDeviceDeletionDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.deletions.decide(id, 'REJECTED', input.comment, {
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
        'Решение по удалению доверенных устройств доступно отдельному согласующему',
      );
    }
    return identity;
  }
}
