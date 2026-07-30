import { Controller, Get, UseGuards } from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { OpaAccessInput, OpaService } from './opa.service';
import { CredentialSecret, VaultService } from './vault.service';

@Controller('integration-check')
@UseGuards(ClientCertificateGuard)
export class IntegrationCheckController {
  constructor(
    private readonly opaService: OpaService,
    private readonly vaultService: VaultService,
  ) {}

  @Get('opa')
  async checkOpa(): Promise<{
    available: boolean;
    allowed: boolean;
  }> {
    const input: OpaAccessInput = {
      user: {
        username: 'ivanov',
        role: 'user',
        groups: ['employees'],
      },
      resource: 'test-app',
      action: 'read_secret',
    };

    const allowed = await this.opaService.isAllowed(input);

    return {
      available: true,
      allowed,
    };
  }

  @Get('vault')
  async checkVault(): Promise<{
    available: boolean;
    fields: string[];
  }> {
    const secret = await this.vaultService.readSecret<CredentialSecret>();

    return {
      available: true,
      fields: Object.keys(secret),
    };
  }
}
