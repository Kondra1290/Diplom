import {
  CreateEnrollmentStationRequestDto,
  EnrollmentStationDecisionDto,
} from './dto/enrollment-station-onboarding.dto';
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
  Req,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { AdministratorStationGuard } from '../auth/administrator-station.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import {
  AuthorizeEnrollmentStationDto,
  CompleteTokenProofDto,
  CreateTokenEnrollmentDto,
  RegisterEnrollmentStationDto,
  SubmitTokenCsrDto,
  TokenEnrollmentDecisionDto,
} from './dto/token-enrollment.dto';
import { EnrollmentStationOnboardingService } from './enrollment-station-onboarding.service';
import { EnrollmentStationGuard } from './enrollment-station.guard';
import type { EnrollmentStationRequest } from './enrollment-station.guard';
import type { TokenEnrollmentStatus } from './token-enrollment.entity';
import { TokenEnrollmentService } from './token-enrollment.service';

@Controller('admin/token-enrollments')
@UseGuards(ClientCertificateGuard, AdministratorStationGuard)
export class TokenEnrollmentAdminController {
  constructor(
    private readonly service: TokenEnrollmentService,
    private readonly stationOnboarding: EnrollmentStationOnboardingService,
    private readonly ldapService: LdapService,
  ) {}

  @Get('station-requests')
  async listStationRequests(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.stationOnboarding.listRequests();
  }

  @Post('station-requests')
  async createStationRequest(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() input: CreateEnrollmentStationRequestDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.stationOnboarding.createRequest(input, { actor, ipAddress });
  }

  @Post('station-requests/:id/bootstrap')
  async issueStationBootstrap(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.stationOnboarding.issueBootstrap(id, { actor, ipAddress });
  }

  @Post('station-requests/:id/cancel')
  async cancelStationRequest(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.stationOnboarding.cancelRequest(id, { actor, ipAddress });
  }

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: TokenEnrollmentStatus,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.listRequests(status, actor.username);
  }

  @Get('tokens')
  async listTokens(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.service.listTokens();
  }

  @Get('stations')
  async listStations(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.service.listStations();
  }

  @Post('stations')
  async registerStation(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() input: RegisterEnrollmentStationDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.registerStation(input, { actor, ipAddress });
  }

  @Post('stations/:id/disable')
  async disableStation(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.disableStation(id, { actor, ipAddress });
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

  @Post(':id/authorize-station')
  async authorizeStation(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: AuthorizeEnrollmentStationDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.authorizeStation(id, input, { actor, ipAddress });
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

  @Post('tokens/:id/suspend')
  async suspend(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.changeTokenStatus(id, 'suspend', { actor, ipAddress });
  }

  @Post('tokens/:id/restore')
  async restore(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.changeTokenStatus(id, 'restore', { actor, ipAddress });
  }

  @Post('tokens/:id/revoke')
  async revoke(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.service.changeTokenStatus(id, 'revoke', { actor, ipAddress });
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
    private readonly stationOnboarding: EnrollmentStationOnboardingService,
    private readonly ldapService: LdapService,
  ) {}

  @Get('station-requests')
  async listStationRequests(@ClientIdentity() clientIdentity: string) {
    await this.requireApprover(clientIdentity);
    return this.stationOnboarding.listRequests();
  }

  @Post('station-requests/:id/approve')
  async approveStationRequest(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: EnrollmentStationDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.stationOnboarding.decide(
      id,
      'APPROVED',
      actor,
      input.comment,
      ipAddress,
    );
  }

  @Post('station-requests/:id/reject')
  async rejectStationRequest(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: EnrollmentStationDecisionDto,
  ) {
    const actor = await this.requireApprover(clientIdentity);
    return this.stationOnboarding.decide(
      id,
      'REJECTED',
      actor,
      input.comment,
      ipAddress,
    );
  }

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query('status') status?: TokenEnrollmentStatus,
  ) {
    await this.requireApprover(clientIdentity);
    return this.service.listRequests(status);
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

@Controller('enrollment-station')
@UseGuards(EnrollmentStationGuard)
export class EnrollmentStationController {
  constructor(private readonly service: TokenEnrollmentService) {}

  @Get('jobs/next')
  async next(@Req() request: EnrollmentStationRequest) {
    return this.service.nextStationJob(request.enrollmentStationId!);
  }

  @Post('jobs/:id/csr')
  async submitCsr(
    @Req() request: EnrollmentStationRequest,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: SubmitTokenCsrDto,
  ) {
    return this.service.submitCsr(id, request.enrollmentStationId!, input);
  }

  @Post('jobs/:id/proof')
  async completeProof(
    @Req() request: EnrollmentStationRequest,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: CompleteTokenProofDto,
  ) {
    return this.service.completeProof(id, request.enrollmentStationId!, input);
  }
}
