import { Module } from '@nestjs/common';

import { AuditModule } from '../audit/audit.module';
import { AuthModule } from '../auth/auth.module';
import { LdapModule } from '../ldap/ldap.module';
import { ResourceModule } from '../resources/resource.module';
import { CertificateAdministrationController } from './certificate-administration.controller';
import { CertificateAdministrationService } from './certificate-administration.service';
import { ResourceAdministrationController } from './resource-administration.controller';
import { ResourceAdministrationService } from './resource-administration.service';

@Module({
  imports: [AuthModule, LdapModule, AuditModule, ResourceModule],
  controllers: [
    CertificateAdministrationController,
    ResourceAdministrationController,
  ],
  providers: [CertificateAdministrationService, ResourceAdministrationService],
})
export class AdminModule {}
