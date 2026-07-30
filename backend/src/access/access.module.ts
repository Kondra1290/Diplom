import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AuditModule } from '../audit/audit.module';
import { AuthModule } from '../auth/auth.module';
import { IntegrationsModule } from '../integrations/integrations.module';
import { LdapModule } from '../ldap/ldap.module';
import { ResourceModule } from '../resources/resource.module';
import { AccessRequest } from './access-request.entity';
import { AccessRequestService } from './access-request.service';
import { AccessController } from './access.controller';
import { AccessService } from './access.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([AccessRequest]),
    AuditModule,
    AuthModule,
    IntegrationsModule,
    LdapModule,
    ResourceModule,
  ],
  controllers: [AccessController],
  providers: [AccessService, AccessRequestService],
})
export class AccessModule {}
