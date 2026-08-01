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
import { ClientIdentity } from '../auth/client-identity.decorator';
import { AccessService } from './access.service';
import { AccessRequestDto } from './dto/access-request.dto';

@Controller('access')
@UseGuards(ClientCertificateGuard)
export class AccessController {
  constructor(private readonly accessService: AccessService) {}

  @Post('request')
  async requestAccess(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() dto: AccessRequestDto,
  ) {
    const response = await this.accessService.requestAccess(
      clientIdentity,
      dto,
      ipAddress,
    );

    if (!response.allowed) {
      throw new ForbiddenException({
        allowed: false,
        correlationId: response.correlationId,
        reason: response.reason,
      });
    }

    return response;
  }

  @Get('sessions/:sessionId/content')
  async getSessionContent(
    @ClientIdentity() clientIdentity: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Res() response: Response,
  ): Promise<void> {
    const upstream = await this.accessService.getSessionContent(
      clientIdentity,
      sessionId,
    );

    response.setHeader('Content-Type', upstream.contentType);
    response.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    );
    response.send(upstream.body);
  }

  @Delete('sessions/:sessionId')
  @HttpCode(204)
  async closeSession(
    @ClientIdentity() clientIdentity: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
  ): Promise<void> {
    await this.accessService.closeSession(clientIdentity, sessionId);
  }
}
