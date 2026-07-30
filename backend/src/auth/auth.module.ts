import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { CertificateRevocationService } from './certificate-revocation.service';
import { ClientCertificateGuard } from './client-certificate.guard';
import { RevokedClientCertificate } from './revoked-client-certificate.entity';

@Module({
  imports: [TypeOrmModule.forFeature([RevokedClientCertificate])],
  providers: [CertificateRevocationService, ClientCertificateGuard],
  exports: [CertificateRevocationService, ClientCertificateGuard],
})
export class AuthModule {}
