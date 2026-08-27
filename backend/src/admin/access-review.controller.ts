import {
  Body,
  Controller,
  ForbiddenException,
  Get,
  Ip,
  Param,
  ParseUUIDPipe,
  Post,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { AccessReviewService } from './access-review.service';
import { AccessReviewDecisionDto } from './dto/access-review-decision.dto';

@Controller('admin/access-reviews')
@UseGuards(ClientCertificateGuard)
export class AccessReviewController {
  constructor(
    private readonly reviews: AccessReviewService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);
    return this.reviews.list();
  }

  @Post()
  async start(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.reviews.start({ actor, ipAddress });
  }

  @Post('items/:id/decision')
  async decide(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe()) id: string,
    @Body() input: AccessReviewDecisionDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);
    return this.reviews.decide(id, input.decision, input.comment, {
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
        'Ревизия прав доступна только администратору системы',
      );
    }
    return identity;
  }
}
