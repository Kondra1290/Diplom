import { forwardRef, Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AccessRequestRateLimitGuard } from './access-request-rate-limit.guard';
import { ClientCertificateGuard } from './client-certificate.guard';
import { DemoCertificateRevocation } from './demo-certificate-revocation.entity';
import { DemoCertificateRevocationService } from './demo-certificate-revocation.service';
import { DemoCertificateRegistryService } from './demo-certificate-registry.service';
import { AuditModule } from '../audit/audit.module';
import { HardwareToken } from './hardware-token.entity';
import { HardwareTokenValidationService } from './hardware-token-validation.service';
import { TrustedDevice } from '../admin/trusted-device.entity';
import { TrustedDeviceAccessService } from './trusted-device-access.service';
import { TrustedDeviceAuthGrant } from './trusted-device-grant.entity';
import { TrustedDeviceSession } from './trusted-device-session.entity';
import { TrustedDeviceAuthLifecycleService } from './trusted-device-auth-lifecycle.service';
import { UserCertificateSelectionService } from './user-certificate-selection.service';
import { TestingCertificateRegistryService } from './testing-certificate-registry.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([
      DemoCertificateRevocation,
      HardwareToken,
      TrustedDevice,
      TrustedDeviceAuthGrant,
      TrustedDeviceSession,
    ]),
    forwardRef(() => AuditModule),
  ],
  providers: [
    AccessRequestRateLimitGuard,
    DemoCertificateRegistryService,
    DemoCertificateRevocationService,
    ClientCertificateGuard,
    HardwareTokenValidationService,
    TrustedDeviceAccessService,
    TrustedDeviceAuthLifecycleService,
    UserCertificateSelectionService,
    TestingCertificateRegistryService,
  ],
  exports: [
    AccessRequestRateLimitGuard,
    DemoCertificateRegistryService,
    DemoCertificateRevocationService,
    ClientCertificateGuard,
    HardwareTokenValidationService,
    TrustedDeviceAccessService,
    TrustedDeviceAuthLifecycleService,
    UserCertificateSelectionService,
    TestingCertificateRegistryService,
  ],
})
export class AuthModule {}
