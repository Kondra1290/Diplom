import { Controller, Get, Ip, UseGuards } from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { OpaService } from '../integrations/opa.service';
import { createPolicyRequestContext } from '../integrations/policy-request-context';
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
    @Ip() ipAddress: string,
  ): Promise<ResourceSummary[]> {
    const identity = await this.ldapService.findIdentity(clientIdentity);
    const resources = await this.resourceService.listActive();
    const policyRequest = createPolicyRequestContext(ipAddress);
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
          request: policyRequest,
        }),
      ),
    );

    return resources.filter((_resource, index) => decisions[index]);
  }
}
