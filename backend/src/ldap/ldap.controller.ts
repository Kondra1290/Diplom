import {
  Controller,
  ForbiddenException,
  Get,
  Ip,
  Optional,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
import { randomUUID } from 'node:crypto';
import { resolve } from 'node:path';

import { AuditService } from '../audit/audit.service';
import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from './ldap.service';

@Controller('ldap')
export class LdapController {
  constructor(
    private readonly ldapService: LdapService,
    @Optional() private readonly auditService?: AuditService,
  ) {}

  @Get('status')
  getStatus(): { configured: boolean } {
    return {
      configured: this.ldapService.isConfigured(),
    };
  }

  @Get('me')
  @UseGuards(ClientCertificateGuard)
  async getCurrentIdentity(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress?: string,
  ) {
    try {
      const identity = await this.ldapService.findIdentity(clientIdentity);
      await this.auditService?.record({
        correlationId: randomUUID(),
        eventTypeCode: 'USER_LOGIN_SUCCEEDED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'authenticate_user',
        objectTypeCode: 'LDAP_USER',
        actorUsername: identity.username,
        actorRole: identity.role,
        actorGroups: identity.groups,
        objectName: identity.username,
        ipAddress,
        message: 'Пользователь успешно прошёл аутентификацию по сертификату',
      });
      return identity;
    } catch (error: unknown) {
      await this.auditService
        ?.record({
          correlationId: randomUUID(),
          eventTypeCode: 'USER_LOGIN_FAILED',
          resultCode: 'DENY',
          severityCode: 'WARN',
          actionCode: 'authenticate_user',
          objectTypeCode: 'LDAP_USER',
          actorUsername: clientIdentity || 'unknown',
          objectName: clientIdentity || undefined,
          ipAddress,
          message:
            error instanceof Error
              ? error.message.slice(0, 500)
              : 'Пользователь не найден в OpenLDAP',
        })
        .catch(() => undefined);
      throw error;
    }
  }

  @Get('admin-login')
  @UseGuards(ClientCertificateGuard)
  async completeAdministratorLogin(
    @ClientIdentity() clientIdentity: string,
    @Res() response: Response,
  ): Promise<void> {
    await this.requireSystemAdministrator(clientIdentity);
    response.redirect(303, '/ldap/admin-console');
  }

  @Get('login')
  @UseGuards(ClientCertificateGuard)
  async completeLogin(
    @ClientIdentity() clientIdentity: string,
    @Res() response: Response,
  ): Promise<void> {
    const identity = await this.ldapService.findIdentity(clientIdentity);

    if (identity.canManageSystem) {
      response.redirect(303, '/ldap/admin-console');
      return;
    }

    if (identity.canApproveAccess) {
      response.redirect(303, '/ldap/approver-console');
      return;
    }

    response.redirect(303, '/ldap/access-console');
  }

  @Get('admin-console')
  @UseGuards(ClientCertificateGuard)
  async renderAdministratorConsole(
    @ClientIdentity() clientIdentity: string,
    @Res() response: Response,
  ): Promise<void> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canManageSystem) {
      this.redirectToIdentityConsole(identity, response);
      return;
    }
    this.sendFrontendConsole(response);
  }

  @Get('admin-presence')
  @UseGuards(ClientCertificateGuard)
  async verifyAdministratorPresence(
    @ClientIdentity() clientIdentity: string,
  ): Promise<{ present: true }> {
    await this.requireSystemAdministrator(clientIdentity);
    return { present: true };
  }

  @Get('approver-console')
  @UseGuards(ClientCertificateGuard)
  async renderApproverConsole(
    @ClientIdentity() clientIdentity: string,
    @Res() response: Response,
  ): Promise<void> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canApproveAccess || identity.canManageSystem) {
      this.redirectToIdentityConsole(identity, response);
      return;
    }
    this.sendFrontendConsole(response);
  }

  @Get('access-console')
  @UseGuards(ClientCertificateGuard)
  async renderAccessConsole(
    @ClientIdentity() clientIdentity: string,
    @Res() response: Response,
  ): Promise<void> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (identity.canManageSystem || identity.canApproveAccess) {
      this.redirectToIdentityConsole(identity, response);
      return;
    }
    this.sendFrontendConsole(response);
  }

  private sendFrontendConsole(response: Response): void {
    response.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; img-src 'self' data:; script-src 'self'; style-src 'self'; connect-src 'self'",
    );
    response.sendFile(
      resolve(
        process.env.FRONTEND_DIST_PATH ?? '../frontend/dist',
        'index.html',
      ),
    );
  }

  private redirectToIdentityConsole(
    identity: LdapUserIdentity,
    response: Response,
  ): void {
    const location = identity.canManageSystem
      ? '/ldap/admin-console'
      : identity.canApproveAccess
        ? '/ldap/approver-console'
        : '/ldap/access-console';
    response.redirect(303, location);
  }

  private async requireSystemAdministrator(
    clientIdentity: string,
  ): Promise<void> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'The presented certificate does not belong to a system administrator',
      );
    }
  }
}
