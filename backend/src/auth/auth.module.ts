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

@Module({
  imports: [
    TypeOrmModule.forFeature([DemoCertificateRevocation, HardwareToken]),
    forwardRef(() => AuditModule),
  ],
  providers: [
    AccessRequestRateLimitGuard,
    DemoCertificateRegistryService,
    DemoCertificateRevocationService,
    ClientCertificateGuard,
    HardwareTokenValidationService,
  ],
  exports: [
    AccessRequestRateLimitGuard,
    DemoCertificateRegistryService,
    DemoCertificateRevocationService,
    ClientCertificateGuard,
    HardwareTokenValidationService,
  ],
})
export class AuthModule {}
