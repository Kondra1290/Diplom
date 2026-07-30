import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AuthModule } from '../auth/auth.module';
import { LdapModule } from '../ldap/ldap.module';
import { AuditLog } from './audit-log.entity';
import {
  AuditAction,
  AuditEventType,
  AuditObjectType,
  AuditResult,
  AuditSeverityLevel,
  AuditSource,
} from './audit-reference.entities';
import { AuditController } from './audit.controller';
import { AuditService } from './audit.service';

export const AUDIT_ENTITIES = [
  AuditLog,
  AuditEventType,
  AuditSource,
  AuditResult,
  AuditSeverityLevel,
  AuditAction,
  AuditObjectType,
];

@Module({
  imports: [TypeOrmModule.forFeature(AUDIT_ENTITIES), AuthModule, LdapModule],
  controllers: [AuditController],
  providers: [AuditService],
  exports: [AuditService],
})
export class AuditModule {}
