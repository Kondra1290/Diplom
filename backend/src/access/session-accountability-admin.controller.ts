import {
  Controller,
  ForbiddenException,
  Get,
  Query,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { AdministratorStationGuard } from '../auth/administrator-station.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService } from '../ldap/ldap.service';
import { AccessRequestService } from './access-request.service';

@Controller('admin/access-sessions')
@UseGuards(ClientCertificateGuard, AdministratorStationGuard)
export class SessionAccountabilityAdminController {
  constructor(
    private readonly accessRequestService: AccessRequestService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
    @Query('limit') limit?: string,
  ) {
    const identity = await this.ldapService.findIdentity(clientIdentity);

    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Сводка сессий доступна только администраторам системы',
      );
    }

    const parsedLimit = limit ? Number(limit) : 200;
    const sessions = await this.accessRequestService.listSessionAccountability(
      Number.isSafeInteger(parsedLimit) ? parsedLimit : 200,
    );

    return sessions.map((session) => ({
      sessionId: session.sessionId,
      correlationId: session.correlationId,
      username: session.actorUsername,
      certificateSerial: session.certificateSerial,
      sourceIp: session.ipAddress,
      resourceCode: session.resource.code,
      managedAccountId: session.managedAccountId,
      connectorType: session.connectorType,
      openedAt: session.sessionOpenedAt,
      closedAt: session.sessionClosedAt,
      expiresByStatus: session.status,
      terminationReason: session.terminationReason,
      activityCount: session.activityCount,
      errorCount: session.errorCount,
      lastActivityAt: session.lastActivityAt,
    }));
  }
}
