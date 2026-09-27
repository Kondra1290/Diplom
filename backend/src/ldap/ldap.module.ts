import { Module } from '@nestjs/common';

import { AuthModule } from '../auth/auth.module';
import { AdministratorStationModule } from '../auth/administrator-station.module';
import { LdapController } from './ldap.controller';
import { LdapService } from './ldap.service';

@Module({
  imports: [AuthModule, AdministratorStationModule],
  controllers: [LdapController],
  providers: [LdapService],
  exports: [LdapService],
})
export class LdapModule {}
