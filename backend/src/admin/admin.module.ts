import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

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
import { CredentialRotationJob } from './credential-rotation.entity';
import { CredentialRotationService } from './credential-rotation.service';
import { LdapManagementCredentialService } from './ldap-management-credential.service';
import { AccessReviewCampaign, AccessReviewItem } from './access-review.entity';
import { AccessReviewController } from './access-review.controller';
import { AccessReviewService } from './access-review.service';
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

@Module({
  imports: [
    TypeOrmModule.forFeature([
      CredentialRotationJob,
      AccessReviewCampaign,
      AccessReviewItem,
      ResourcePolicyChange,
      HardwareToken,
      EnrollmentStation,
      TokenEnrollmentRequest,
    ]),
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
    AccessReviewController,
    ResourcePolicyChangeAdminController,
    ResourcePolicyChangeApproverController,
    TokenEnrollmentAdminController,
    TokenEnrollmentApproverController,
    EnrollmentStationController,
  ],
  providers: [
    CertificateAdministrationService,
    ResourceAdministrationService,
    UserAdministrationService,
    CredentialRotationService,
    LdapManagementCredentialService,
    AccessReviewService,
    ResourcePolicyChangeService,
    TokenEnrollmentService,
    EnrollmentStationGuard,
  ],
})
export class AdminModule {}
