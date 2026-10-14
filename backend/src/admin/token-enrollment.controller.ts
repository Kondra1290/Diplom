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
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import {
  ClientCertificateSerialNumber,
  ClientIdentity,
} from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import {
  CreateTestTokenRebindDto,
  CreateTokenEnrollmentDto,
  DownloadTokenEnrollmentScriptDto,
  TokenEnrollmentDecisionDto,
} from './dto/token-enrollment.dto';
import type { TokenEnrollmentStatus } from './token-enrollment.entity';
import { TokenEnrollmentService } from './token-enrollment.service';
import type { HardwareTokenActionRequestStatus } from './hardware-token-action-request.entity';
import { HardwareTokenActionRequestService } from './hardware-token-action-request.service';
import { TokenEnrollmentScriptService } from './token-enrollment-script.service';

@Controller('admin/token-enrollments')
@UseGuards(ClientCertificateGuard)
export class TokenEnrollmentAdminController {
  constructor(
    private readonly service: TokenEnrollmentService,
    private readonly ldapService: LdapService,
    private readonly tokenActions: HardwareTokenActionRequestService,
    private readonly enrollmentScripts: TokenEnrollmentScriptService,
  ) {}

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: TokenEnrollmentStatus,
  ) {
    await this.requireAdministrator(clientIdentity);
    return this.service.listRequests(status);
  }

  @Get('tokens')
  async listTokens(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.service.listTokens();
  }

  @Get('token-actions')
  async listTokenActions(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: HardwareTokenActionRequestStatus,
  ) {
    await this.requireAdministrator(clientIdentity);
    return this.tokenActions.list(status);
  }

  @Get('test-rebind/configuration')
  async testRebindConfiguration(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.service.getTestRebindConfiguration();
  }

  @Post('test-rebind')
  async createTestRebind(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerial: string,
    @Ip() ipAddress: string,
    @Body() input: CreateTestTokenRebindDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.createTestRebind(input, {
      actor,
      ipAddress,
      certificateSerial,
    });
  }

  @Post('test-rebind/download-script')
  async downloadTestRebindScript(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerial: string,
    @Ip() ipAddress: string,
    @Body() input: CreateTestTokenRebindDto,
    @Res({ passthrough: true }) response: Response,
  ): Promise<string> {
    const actor = await this.requireAdministrator(clientIdentity);
    const ticket = await this.service.createTestRebind(input, {
      actor,
      ipAddress,
      certificateSerial,
    });
    if (!ticket.deviceSerial) {
      throw new ForbiddenException(
        'Для скачивания скрипта отсутствует серийный номер токена',
      );
    }
    response.setHeader('Content-Type', 'application/x-msdos-program');
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="token-rebind-${ticket.enrollment.username}.cmd"`,
    );
    response.setHeader('Cache-Control', 'no-store, max-age=0');
    response.setHeader('Pragma', 'no-cache');
    return this.enrollmentScripts.render(ticket, ticket.deviceSerial);
  }

  @Post()
  async create(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() input: CreateTokenEnrollmentDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.createRequest(input, { actor, ipAddress });
  }

  @Post(':id/issue-ticket')
  async issueTicket(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.issueEnrollmentTicket(id, { actor, ipAddress });
  }

  @Post(':id/download-script')
  async downloadScript(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: DownloadTokenEnrollmentScriptDto,
    @Res({ passthrough: true }) response: Response,
  ): Promise<string> {
    const actor = await this.requireAdministrator(clientIdentity);
    const ticket = await this.service.issueEnrollmentTicket(id, {
      actor,
      ipAddress,
    });
    response.setHeader('Content-Type', 'application/x-msdos-program');
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="token-enrollment-${ticket.enrollment.username}.cmd"`,
    );
    response.setHeader('Cache-Control', 'no-store, max-age=0');
    response.setHeader('Pragma', 'no-cache');
    return this.enrollmentScripts.render(ticket, input.deviceSerial);
  }

  @Post(':id/cancel')
  async cancel(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.cancelRequest(id, { actor, ipAddress });
  }

  @Post(':id/test-rollback')
  async rollbackTestRebind(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.rollbackTestRebind(id, { actor, ipAddress });
  }

  @Post('tokens/:id/suspend')
  async suspend(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.tokenActions.request(id, 'SUSPEND', { actor, ipAddress });
  }

  @Post('tokens/:id/restore')
  async restore(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    await this.tokenActions.assertNoPending(id);
    return this.service.changeTokenStatus(id, 'restore', { actor, ipAddress });
  }

  @Post('tokens/:id/revoke')
  async revoke(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.tokenActions.request(id, 'REVOKE', { actor, ipAddress });
  }

  @Post('token-actions/:id/cancel')
  async cancelTokenAction(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.tokenActions.cancel(id, { actor, ipAddress });
  }

  private async requireAdministrator(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Регистрация токенов доступна только администраторам системы',
      );
    }
    return identity;
  }
}

@Controller('approver/token-enrollments')
@UseGuards(ClientCertificateGuard)
export class TokenEnrollmentApproverController {
  constructor(
    private readonly service: TokenEnrollmentService,
    private readonly ldapService: LdapService,
    private readonly tokenActions: HardwareTokenActionRequestService,
  ) {}

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: TokenEnrollmentStatus,
  ) {
    await this.requireApprover(clientIdentity);
    return this.service.listRequests(status);
  }

  @Get('token-actions')
  async listTokenActions(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: HardwareTokenActionRequestStatus,
  ) {
    await this.requireApprover(clientIdentity);
    return this.tokenActions.list(status);
  }

  @Post('token-actions/:id/approve')
  async approveTokenAction(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TokenEnrollmentDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.tokenActions.decide(id, 'APPROVED', input.comment, {
      actor,
      ipAddress,
    });
  }

  @Post('token-actions/:id/reject')
  async rejectTokenAction(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TokenEnrollmentDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.tokenActions.decide(id, 'REJECTED', input.comment, {
      actor,
      ipAddress,
    });
  }

  @Post(':id/approve')
  async approve(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TokenEnrollmentDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.service.decide(id, 'APPROVED', actor, input.comment, ipAddress);
  }

  @Post(':id/reject')
  async reject(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: TokenEnrollmentDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.service.decide(id, 'REJECTED', actor, input.comment, ipAddress);
  }

  private async requireApprover(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canApproveAccess || identity.canManageSystem) {
      throw new ForbiddenException(
        'Решение по регистрации токенов доступно отдельному согласующему',
      );
    }
    return identity;
  }
}
