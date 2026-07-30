import { Controller, Get, UseGuards } from '@nestjs/common';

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
}
