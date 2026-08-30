import { forwardRef, Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { CertificateRevocationService } from './certificate-revocation.service';
import { AccessRequestRateLimitGuard } from './access-request-rate-limit.guard';
import { ClientCertificateGuard } from './client-certificate.guard';
import { RevokedClientCertificate } from './revoked-client-certificate.entity';
import { AuditModule } from '../audit/audit.module';
import { HardwareToken } from './hardware-token.entity';
import { HardwareTokenValidationService } from './hardware-token-validation.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([RevokedClientCertificate, HardwareToken]),
    forwardRef(() => AuditModule),
  ],
  providers: [
    AccessRequestRateLimitGuard,
    CertificateRevocationService,
    ClientCertificateGuard,
    HardwareTokenValidationService,
  ],
  exports: [
    AccessRequestRateLimitGuard,
    CertificateRevocationService,
    ClientCertificateGuard,
    HardwareTokenValidationService,
  ],
})
export class AuthModule {}
