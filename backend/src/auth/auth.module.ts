import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { CertificateRevocationService } from './certificate-revocation.service';
import { AccessRequestRateLimitGuard } from './access-request-rate-limit.guard';
import { ClientCertificateGuard } from './client-certificate.guard';
import { RevokedClientCertificate } from './revoked-client-certificate.entity';

@Module({
  imports: [TypeOrmModule.forFeature([RevokedClientCertificate])],
  providers: [
    AccessRequestRateLimitGuard,
    CertificateRevocationService,
    ClientCertificateGuard,
  ],
  exports: [
    AccessRequestRateLimitGuard,
    CertificateRevocationService,
    ClientCertificateGuard,
  ],
})
export class AuthModule {}
