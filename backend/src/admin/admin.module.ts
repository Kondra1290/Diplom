import { Module } from '@nestjs/common';

import { AuditModule } from '../audit/audit.module';
import { AuthModule } from '../auth/auth.module';
import { LdapModule } from '../ldap/ldap.module';
import { CertificateAdministrationController } from './certificate-administration.controller';
import { CertificateAdministrationService } from './certificate-administration.service';

@Module({
  imports: [AuthModule, LdapModule, AuditModule],
  controllers: [CertificateAdministrationController],
  providers: [CertificateAdministrationService],
})
export class AdminModule {}
