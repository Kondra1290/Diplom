import {
  Body,
  Controller,
  ForbiddenException,
  Ip,
  Post,
  UseGuards,
} from '@nestjs/common';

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
}
