import { Controller, Get, UseGuards } from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { OpaService } from '../integrations/opa.service';
import { LdapService } from '../ldap/ldap.service';
import { ResourceService, ResourceSummary } from './resource.service';

@Controller('resources')
@UseGuards(ClientCertificateGuard)
export class ResourceController {
  constructor(
    private readonly resourceService: ResourceService,
    private readonly ldapService: LdapService,
    private readonly opaService: OpaService,
  ) {}

  @Get()
  async list(
    @ClientIdentity() clientIdentity: string,
  ): Promise<ResourceSummary[]> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    const resources = await this.resourceService.listActive();
    const decisions = await Promise.all(
      resources.map((resource) =>
        this.opaService.isAllowed({
          user: {
            username: identity.username,
            role: identity.role,
            groups: identity.groups,
          },
          resource: resource.code,
          action: resource.allowedAction,
        }),
      ),
    );

    return resources.filter((_resource, index) => decisions[index]);
  }
}
