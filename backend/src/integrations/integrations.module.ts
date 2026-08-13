import { HttpModule } from '@nestjs/axios';
import { Module } from '@nestjs/common';

import { AuthModule } from '../auth/auth.module';
import { OpaService } from './opa.service';
import { VaultService } from './vault.service';
import { VaultRotationService } from './vault-rotation.service';

@Module({
  imports: [
    AuthModule,
    HttpModule.register({
      timeout: 5000,
      maxRedirects: 0,
    }),
  ],
  providers: [OpaService, VaultService, VaultRotationService],
  exports: [OpaService, VaultService, VaultRotationService],
})
export class IntegrationsModule {}
