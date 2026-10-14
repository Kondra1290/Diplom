import { forwardRef, Module } from '@nestjs/common';

import { AuthModule } from '../auth/auth.module';
import { AuditModule } from '../audit/audit.module';
import { LdapController } from './ldap.controller';
import { LdapService } from './ldap.service';

@Module({
  imports: [AuthModule, forwardRef(() => AuditModule)],
  controllers: [LdapController],
  providers: [LdapService],
  exports: [LdapService],
})
export class LdapModule {}
