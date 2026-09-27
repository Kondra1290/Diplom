import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';

import type { AuthenticatedRequest } from './client-identity.decorator';
import { AdministratorStationBindingService } from './administrator-station-binding.service';

@Injectable()
export class AdministratorStationGuard implements CanActivate {
  constructor(private readonly bindings: AdministratorStationBindingService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    await this.bindings.assertAdministrativeAccess(
      request.clientIdentity ?? '',
      request.ip,
    );
    return true;
  }
}
