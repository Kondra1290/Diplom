import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AccessModule } from '../access/access.module';
import { AuditModule } from '../audit/audit.module';
import { AuthModule } from '../auth/auth.module';
import { IntegrationsModule } from '../integrations/integrations.module';
import { LdapModule } from '../ldap/ldap.module';
import { ResourceModule } from '../resources/resource.module';
import {
  CertificateActionApproverController,
  CertificateAdministrationController,
} from './certificate-administration.controller';
import { DemoCertificateAdministrationService } from './certificate-administration.service';
import { ClientCertificateActionRequest } from './client-certificate-action-request.entity';
import { ClientCertificateActionRequestService } from './client-certificate-action-request.service';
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
import { TokenEnrollmentRequest } from './token-enrollment.entity';
import { TokenEnrollmentService } from './token-enrollment.service';
import { TokenSetupChallenge } from './token-setup-challenge.entity';
import { EnrollmentAgentLifecycleService } from './enrollment-agent-lifecycle.service';
import { TokenSetupService } from './token-setup.service';
import {
  TokenEnrollmentAdminController,
  TokenEnrollmentApproverController,
} from './token-enrollment.controller';
import { HardwareTokenActionRequest } from './hardware-token-action-request.entity';
import { HardwareTokenActionRequestService } from './hardware-token-action-request.service';
import { TokenEnrollmentScriptService } from './token-enrollment-script.service';
import { TrustedDevice } from './trusted-device.entity';
import {
  TrustedDeviceApproverController,
  TrustedDeviceController,
} from './trusted-device.controller';
import { TrustedDeviceService } from './trusted-device.service';
import { SoftwareCertificateEnrollment } from './software-certificate-enrollment.entity';
import { SoftwareCertificateEnrollmentService } from './software-certificate-enrollment.service';
import { SoftwareCertificateEnrollmentScriptService } from './software-certificate-enrollment-script.service';
import {
  SoftwareCertificateEnrollmentApproverController,
  SoftwareCertificateEnrollmentController,
} from './software-certificate-enrollment.controller';
import { TrustedDeviceEnrollment } from './trusted-device-enrollment.entity';
import { TrustedDeviceEnrollmentService } from './trusted-device-enrollment.service';
import { TrustedDeviceDeletionRequest } from './trusted-device-deletion-request.entity';
import { TrustedDeviceDeletionRequestService } from './trusted-device-deletion-request.service';
import { TrustedDeviceEnrollmentRequest } from './trusted-device-enrollment-request.entity';
import { TrustedDeviceEnrollmentRequestService } from './trusted-device-enrollment-request.service';
import { TrustedDeviceEnrollmentPackageService } from './trusted-device-enrollment-package.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([
      CredentialRotationJob,
      ResourcePolicyChange,
      HardwareToken,
      HardwareTokenActionRequest,
      ClientCertificateActionRequest,
      TokenEnrollmentRequest,
      TokenSetupChallenge,
      TrustedDevice,
      SoftwareCertificateEnrollment,
      TrustedDeviceEnrollment,
      TrustedDeviceDeletionRequest,
      TrustedDeviceEnrollmentRequest,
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
    CertificateActionApproverController,
    ResourceAdministrationController,
    UserAdministrationController,
    ResourcePolicyChangeAdminController,
    ResourcePolicyChangeApproverController,
    TokenEnrollmentAdminController,
    TokenEnrollmentApproverController,
    TrustedDeviceController,
    TrustedDeviceApproverController,
    SoftwareCertificateEnrollmentController,
    SoftwareCertificateEnrollmentApproverController,
  ],
  providers: [
    DemoCertificateAdministrationService,
    ClientCertificateActionRequestService,
    ResourceAdministrationService,
    UserAdministrationService,
    CredentialRotationService,
    LdapManagementCredentialService,
    ResourcePolicyChangeService,
    TokenEnrollmentService,
    HardwareTokenActionRequestService,
    TokenSetupService,
    EnrollmentAgentLifecycleService,
    TokenEnrollmentScriptService,
    TrustedDeviceService,
    SoftwareCertificateEnrollmentService,
    SoftwareCertificateEnrollmentScriptService,
    TrustedDeviceEnrollmentService,
    TrustedDeviceDeletionRequestService,
    TrustedDeviceEnrollmentRequestService,
    TrustedDeviceEnrollmentPackageService,
  ],
  exports: [TokenEnrollmentService, EnrollmentAgentLifecycleService],
})
export class AdminModule {}
