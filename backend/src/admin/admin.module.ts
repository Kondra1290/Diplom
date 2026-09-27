import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AccessModule } from '../access/access.module';
import { AuditModule } from '../audit/audit.module';
import { AuthModule } from '../auth/auth.module';
import { AdministratorStationModule } from '../auth/administrator-station.module';
import { IntegrationsModule } from '../integrations/integrations.module';
import { LdapModule } from '../ldap/ldap.module';
import { ResourceModule } from '../resources/resource.module';
import { CertificateAdministrationController } from './certificate-administration.controller';
import { DemoCertificateAdministrationService } from './certificate-administration.service';
import { ResourceAdministrationController } from './resource-administration.controller';
import { ResourceAdministrationService } from './resource-administration.service';
import { UserAdministrationController } from './user-administration.controller';
import { UserAdministrationService } from './user-administration.service';
import { CredentialRotationJob } from './credential-rotation.entity';
import { CredentialRotationService } from './credential-rotation.service';
import { LdapManagementCredentialService } from './ldap-management-credential.service';
import { ResourcePolicyChange } from './resource-policy-change.entity';
import {
  ResourcePolicyChangeAdminController,
  ResourcePolicyChangeApproverController,
} from './resource-policy-change.controller';
import { ResourcePolicyChangeService } from './resource-policy-change.service';
import { HardwareToken } from '../auth/hardware-token.entity';
import {
  EnrollmentStation,
  TokenEnrollmentRequest,
} from './token-enrollment.entity';
import { TokenEnrollmentService } from './token-enrollment.service';
import { EnrollmentStationGuard } from './enrollment-station.guard';
import {
  EnrollmentStationController,
  TokenEnrollmentAdminController,
  TokenEnrollmentApproverController,
} from './token-enrollment.controller';
import { EnrollmentStationRequest } from './enrollment-station-onboarding.entity';
import { EnrollmentStationOnboardingService } from './enrollment-station-onboarding.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([
      CredentialRotationJob,
      ResourcePolicyChange,
      HardwareToken,
      EnrollmentStation,
      TokenEnrollmentRequest,
      EnrollmentStationRequest,
    ]),
    AuthModule,
    AdministratorStationModule,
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
    ResourcePolicyChangeAdminController,
    ResourcePolicyChangeApproverController,
    TokenEnrollmentAdminController,
    TokenEnrollmentApproverController,
    EnrollmentStationController,
  ],
  providers: [
    DemoCertificateAdministrationService,
    ResourceAdministrationService,
    UserAdministrationService,
    CredentialRotationService,
    LdapManagementCredentialService,
    ResourcePolicyChangeService,
    TokenEnrollmentService,
    EnrollmentStationOnboardingService,
    EnrollmentStationGuard,
  ],
  exports: [EnrollmentStationOnboardingService],
})
export class AdminModule {}
