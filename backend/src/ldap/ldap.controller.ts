import {
  Controller,
  ForbiddenException,
  Get,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
import { resolve } from 'node:path';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService } from './ldap.service';

@Controller('ldap')
export class LdapController {
  constructor(private readonly ldapService: LdapService) {}

  @Get('status')
  getStatus(): { configured: boolean } {
    return {
      configured: this.ldapService.isConfigured(),
    };
  }

  @Get('me')
  @UseGuards(ClientCertificateGuard)
  getCurrentIdentity(@ClientIdentity() clientIdentity: string) {
    return this.ldapService.findIdentity(clientIdentity);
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
      if (identity.username !== 'admin1') {
        throw new ForbiddenException(
          'The system-administrator certificate is not allowed',
        );
      }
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
    await this.requireSystemAdministrator(clientIdentity);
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
      throw new ForbiddenException(
        'The presented certificate does not belong to an access approver',
      );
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
      throw new ForbiddenException(
        'The presented certificate belongs to a management console user',
      );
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

  private async requireSystemAdministrator(
    clientIdentity: string,
  ): Promise<void> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    if (identity.username !== 'admin1' || !identity.canManageSystem) {
      throw new ForbiddenException(
        'The presented certificate does not belong to the system administrator',
      );
    }
  }
}
