import { Controller, Get, UseGuards } from '@nestjs/common';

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

export interface PublicResourceSummary {
  code: string;
  name: string;
  description: string | null;
  allowedAction: string;
  connectorType: string;
  sessionTtlSeconds: number;
  approvalRequired: boolean;
  approvalTtlSeconds: number;
  availableNow: boolean;
  operationalStatus?: ResourceSummary['operationalStatus'];
  operationalMessage?: string | null;
  operationalCheckedAt?: string | null;
}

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
  ): Promise<PublicResourceSummary[]> {
    const identity = await this.ldapService.findIdentity(clientIdentity);

    if (identity.canManageSystem) {
      return [];
    }

    const resources = await this.resourceService.listActive();
    const userPolicies = await this.resourceService.listUserAccessPolicies(
      identity.username,
    );
    const policyRequest = createPolicyRequestContext();
    const decisionInputs = resources.map((resource) => {
      const userPolicy =
        userPolicies.get(resource.code) ?? defaultUserAccessPolicy();
      return {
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
      };
    });
    const decisions =
      typeof this.opaService.isAllowedBatch === 'function'
        ? await this.opaService.isAllowedBatch(decisionInputs)
        : await Promise.all(
            decisionInputs.map((input) => this.opaService.isAllowed(input)),
          );

    const availableResources = resources.flatMap((resource, index) => {
      const availableNow = decisions[index];

      if (!availableNow && !userPolicies.has(resource.code)) {
        return [];
      }

      return [{ ...resource, availableNow }];
    });
    const operationalHealth = await this.resourceService.listOperationalHealth(
      availableResources.map((resource) => resource.code),
    );

    return availableResources.map((resource) => {
      const health = operationalHealth.get(resource.code);
      return {
        code: resource.code,
        name: resource.name,
        description: resource.description,
        allowedAction: resource.allowedAction,
        connectorType: resource.connectorType,
        sessionTtlSeconds: resource.sessionTtlSeconds,
        approvalRequired: resource.approvalRequired,
        approvalTtlSeconds: resource.approvalTtlSeconds,
        availableNow: resource.availableNow,
        operationalStatus: health?.status ?? 'UNKNOWN',
        operationalMessage:
          health?.message ?? 'Техническая проверка ещё не выполнялась',
        operationalCheckedAt: health?.checkedAt ?? null,
      };
    });
  }
}
