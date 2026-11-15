import {
  All,
  Body,
  Controller,
  ForbiddenException,
  Get,
  Headers,
  Ip,
  Optional,
  Post,
  Req,
  Res,
  UnauthorizedException,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
import { randomUUID } from 'node:crypto';
import { resolve } from 'node:path';

import { AuditService } from '../audit/audit.service';
import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { BrowserConsoleAuthenticationFilter } from '../auth/browser-console-authentication.filter';
import {
  ClientCertificateSerialNumber,
  ClientIdentity,
} from '../auth/client-identity.decorator';
import type { AuthenticatedRequest } from '../auth/client-identity.decorator';
import {
  readCookieValue,
  TRUSTED_DEVICE_GRANT_COOKIE,
  TRUSTED_DEVICE_SESSION_COOKIE,
  TrustedDeviceAccessService,
} from '../auth/trusted-device-access.service';
import { LdapService, LdapUserIdentity } from './ldap.service';

@Controller('ldap')
export class LdapController {
  constructor(
    private readonly ldapService: LdapService,
    @Optional() private readonly auditService?: AuditService,
    @Optional()
    private readonly trustedDevices?: TrustedDeviceAccessService,
  ) {}

  @Get('status')
  getStatus(): { configured: boolean } {
    return {
      configured: this.ldapService.isConfigured(),
    };
  }

  @All('device-login')
  @UseGuards(ClientCertificateGuard)
  async completeTrustedDeviceLogin(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerial: string,
    @Body('grant') grantBody: unknown,
    @Headers('cookie') cookieHeader: string | undefined,
    @Ip() ipAddress: string,
    @Res() response: Response,
    @Headers('accept') acceptHeader?: string,
    @Req() request?: AuthenticatedRequest,
  ): Promise<void> {
    if (!this.trustedDevices) {
      throw new ForbiddenException(
        'Проверка доверенного рабочего места не настроена',
      );
    }
    const grantCookieName =
      process.env.TRUSTED_DEVICE_GRANT_COOKIE ?? TRUSTED_DEVICE_GRANT_COOKIE;
    const grant =
      typeof grantBody === 'string' && grantBody.length > 0
        ? grantBody
        : (readCookieValue(cookieHeader, grantCookieName) ?? '');
    response.clearCookie(grantCookieName, {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/ldap/device-login',
    });
    const identity = await this.ldapService.findIdentity(clientIdentity);
    const session = await this.trustedDevices.consumeGrant(
      grant,
      identity.username,
      certificateSerial,
      ipAddress,
      request?.clientCertificateKind === 'REGISTERED_HARDWARE_TOKEN' ||
        request?.clientCertificateKind === 'CONFIGURED_ADMIN_TOKEN',
      acceptHeader?.includes('application/json') ?? false,
    );
    const redirectPath = this.identityConsolePath(identity);
    if (acceptHeader?.includes('application/json')) {
      response.status(200).json({
        sessionToken: session.token,
        expiresAt: session.expiresAt.toISOString(),
        redirectPath,
        presenceToken: session.presenceToken ?? null,
        presenceExpiresAt: session.presenceExpiresAt?.toISOString() ?? null,
      });
      return;
    }
    this.setSessionCookie(response, session.token, session.expiresAt);
    response.setHeader('Cache-Control', 'no-store, max-age=0');
    response.redirect(303, redirectPath);
  }

  @Post('token-presence')
  @UseGuards(ClientCertificateGuard)
  async confirmHardwareTokenPresence(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerial: string,
    @Body('presenceToken') presenceToken: unknown,
    @Ip() ipAddress: string,
    @Req() request: AuthenticatedRequest,
  ): Promise<{ present: true; expiresAt: string }> {
    if (
      !request.clientCertificatePresented ||
      (request.clientCertificateKind !== 'REGISTERED_HARDWARE_TOKEN' &&
        request.clientCertificateKind !== 'CONFIGURED_ADMIN_TOKEN')
    ) {
      throw new UnauthorizedException(
        'Подтверждение присутствия требует нового mTLS-соединения с аппаратным сертификатом',
      );
    }
    if (!this.trustedDevices || typeof presenceToken !== 'string') {
      throw new UnauthorizedException(
        'Секрет подтверждения присутствия токена недействителен',
      );
    }

    const confirmed = await this.trustedDevices.confirmTokenPresence(
      presenceToken,
      clientIdentity,
      certificateSerial,
      ipAddress,
    );
    return {
      present: true,
      expiresAt: confirmed.expiresAt.toISOString(),
    };
  }

  @Post('session-login')
  async completeBrowserSessionLogin(
    @Body('sessionToken') sessionToken: unknown,
    @Ip() ipAddress: string,
    @Res() response: Response,
  ): Promise<void> {
    if (!this.trustedDevices || typeof sessionToken !== 'string') {
      throw new UnauthorizedException('Одноразовый токен входа недействителен');
    }
    const session = await this.trustedDevices.exchangeSessionToken(
      sessionToken,
      ipAddress,
    );
    const identity = await this.ldapService.findIdentity(session.username);
    this.setSessionCookie(response, session.token, session.expiresAt);
    response.setHeader('Cache-Control', 'no-store, max-age=0');
    response.redirect(303, this.identityConsolePath(identity));
  }

  private setSessionCookie(
    response: Response,
    token: string,
    expiresAt: Date,
  ): void {
    response.cookie(
      process.env.TRUSTED_DEVICE_SESSION_COOKIE ??
        TRUSTED_DEVICE_SESSION_COOKIE,
      token,
      {
        httpOnly: true,
        secure: true,
        // The session is established by a top-level POST from the HTTP
        // loopback agent and immediately followed by a same-origin GET.
        // Lax permits that safe redirect while still excluding cross-site
        // cookies from unsafe API requests.
        sameSite: 'lax',
        path: '/',
        expires: expiresAt,
      },
    );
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

  @Get('session-status')
  @UseGuards(ClientCertificateGuard)
  getSessionStatus(): { active: true } {
    return { active: true };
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
  @UseFilters(BrowserConsoleAuthenticationFilter)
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
  @UseFilters(BrowserConsoleAuthenticationFilter)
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
  @UseFilters(BrowserConsoleAuthenticationFilter)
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
    response.redirect(303, this.identityConsolePath(identity));
  }

  private identityConsolePath(identity: LdapUserIdentity): string {
    return identity.canManageSystem
      ? '/ldap/admin-console'
      : identity.canApproveAccess
        ? '/ldap/approver-console'
        : '/ldap/access-console';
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
