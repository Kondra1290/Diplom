import {
  Body,
  Controller,
  Delete,
  ForbiddenException,
  Get,
  HttpCode,
  Ip,
  Param,
  ParseUUIDPipe,
  Post,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { AccessRequestRateLimitGuard } from '../auth/access-request-rate-limit.guard';
import {
  AuthenticationSessionId,
  ClientCertificateSerialNumber,
  ClientIdentity,
} from '../auth/client-identity.decorator';
import { AccessService } from './access.service';
import { AccessRequestDto } from './dto/access-request.dto';
import { AccessApprovalService } from './access-approval.service';

@Controller('access')
@UseGuards(ClientCertificateGuard)
export class AccessController {
  constructor(
    private readonly accessService: AccessService,
    private readonly approvals: AccessApprovalService,
  ) {}

  @Post('request')
  @UseGuards(AccessRequestRateLimitGuard)
  async requestAccess(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Ip() ipAddress: string,
    @Body() dto: AccessRequestDto,
    @AuthenticationSessionId() authenticationSessionId?: string,
  ) {
    const response = await this.accessService.requestAccess(
      clientIdentity,
      certificateSerialNumber,
      dto,
      ipAddress,
      authenticationSessionId,
    );

    if (!response.allowed && !('pendingApproval' in response)) {
      throw new ForbiddenException({
        allowed: false,
        correlationId: response.correlationId,
        reason: response.reason,
      });
    }

    return response;
  }

  @Get('approvals')
  async listApprovals(@ClientIdentity() clientIdentity: string) {
    const identity =
      await this.accessService.resolveCurrentIdentity(clientIdentity);
    return this.approvals.listMine(identity.username);
  }

  @Get('sessions/:sessionId/content')
  async getSessionContent(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Ip() ipAddress: string,
    @Res() response: Response,
  ): Promise<void> {
    const upstream = await this.accessService.getSessionContent(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );

    response.setHeader('Content-Type', upstream.contentType);
    response.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    );
    response.send(upstream.body);
  }

  @Get('sessions')
  listActiveSessions(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Ip() ipAddress: string,
  ) {
    return this.accessService.listActiveSessions(
      clientIdentity,
      certificateSerialNumber,
      ipAddress,
    );
  }

  @Delete('sessions/:sessionId')
  @HttpCode(204)
  async closeSession(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
  ): Promise<void> {
    await this.accessService.closeSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
    );
  }
}
