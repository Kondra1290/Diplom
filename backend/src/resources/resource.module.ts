import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AuthModule } from '../auth/auth.module';
import { IntegrationsModule } from '../integrations/integrations.module';
import { LdapModule } from '../ldap/ldap.module';
import { ResourceHealthStatus } from '../diagnostics/resource-health.entity';
import { ResourceController } from './resource.controller';
import { CredentialReference } from './credential-reference.entity';
import { ManagedAccountDependency } from './managed-account-dependency.entity';
import { Resource } from './resource.entity';
import { ResourceService } from './resource.service';
import { UserResourceAccessPolicy } from './user-resource-access-policy.entity';

@Module({
  imports: [
    TypeOrmModule.forFeature([
      Resource,
      CredentialReference,
      ManagedAccountDependency,
      UserResourceAccessPolicy,
      ResourceHealthStatus,
    ]),
    AuthModule,
    IntegrationsModule,
    LdapModule,
  ],
  controllers: [ResourceController],
  providers: [ResourceService],
  exports: [ResourceService],
})
export class ResourceModule {}
