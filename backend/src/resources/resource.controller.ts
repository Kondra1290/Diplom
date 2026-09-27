import { Controller, Get, Ip, UseGuards } from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import {
  createOpaResourcePolicy,
  createOpaUserPolicy,
  OpaService,
} from '../integrations/opa.service';
import { createPolicyRequestContext } from '../integrations/policy-request-context';
import { LdapService } from '../ldap/ldap.service';
import {
  defaultUserAccessPolicy,
  ResourceService,
  ResourceSummary,
} from './resource.service';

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

    if (identity.canManageSystem) {
      return [];
    }

    const resources = await this.resourceService.listActive();
    const userPolicies = await this.resourceService.listUserAccessPolicies(
      identity.username,
    );
    const policyRequest = createPolicyRequestContext(ipAddress);
    const decisions = await Promise.all(
      resources.map((resource) => {
        const userPolicy =
          userPolicies.get(resource.code) ?? defaultUserAccessPolicy();

        return this.opaService.isAllowed({
          user: {
            username: identity.username,
            role: identity.role,
            groups: identity.groups,
          },
          resource: resource.code,
          action: resource.allowedAction,
          request: policyRequest,
          policy: createOpaResourcePolicy(resource),
          user_policy: createOpaUserPolicy(userPolicy),
        });
      }),
    );

    return resources.flatMap((resource, index) => {
      const availableNow = decisions[index];

      if (!availableNow && !userPolicies.has(resource.code)) {
        return [];
      }

      return [{ ...resource, availableNow }];
    });
  }
}
