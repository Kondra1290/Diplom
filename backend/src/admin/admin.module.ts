import { Module } from '@nestjs/common';

import { AccessModule } from '../access/access.module';
import { AuditModule } from '../audit/audit.module';
import { AuthModule } from '../auth/auth.module';
import { IntegrationsModule } from '../integrations/integrations.module';
import { LdapModule } from '../ldap/ldap.module';
import { ResourceModule } from '../resources/resource.module';
import { CertificateAdministrationController } from './certificate-administration.controller';
import { CertificateAdministrationService } from './certificate-administration.service';
import { ResourceAdministrationController } from './resource-administration.controller';
import { ResourceAdministrationService } from './resource-administration.service';
import { UserAdministrationController } from './user-administration.controller';
import { UserAdministrationService } from './user-administration.service';

@Module({
  imports: [
    AuthModule,
    LdapModule,
    AuditModule,
    ResourceModule,
    IntegrationsModule,
    AccessModule,
  ],
  controllers: [
    CertificateAdministrationController,
    ResourceAdministrationController,
    UserAdministrationController,
  ],
  providers: [
    CertificateAdministrationService,
    ResourceAdministrationService,
    UserAdministrationService,
  ],
})
export class AdminModule {}
