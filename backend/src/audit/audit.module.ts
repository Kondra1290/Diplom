import { forwardRef, Module } from '@nestjs/common';
import { HttpModule } from '@nestjs/axios';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AuthModule } from '../auth/auth.module';
import { IntegrationsModule } from '../integrations/integrations.module';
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
import { AuditCheckpointService } from './audit-checkpoint.service';
import { AuditCheckpointDeliveryState } from './audit-checkpoint-state.entity';
import { NotificationOutbox, SecurityAlert } from './security-alert.entity';
import { SecurityAlertController } from './security-alert.controller';
import {
  SecurityAlertDispatcher,
  SecurityAlertService,
} from './security-alert.service';

export const AUDIT_ENTITIES = [
  AuditLog,
  AuditEventType,
  AuditSource,
  AuditResult,
  AuditSeverityLevel,
  AuditAction,
  AuditObjectType,
  SecurityAlert,
  NotificationOutbox,
  AuditCheckpointDeliveryState,
];

@Module({
  imports: [
    TypeOrmModule.forFeature(AUDIT_ENTITIES),
    forwardRef(() => AuthModule),
    forwardRef(() => LdapModule),
    IntegrationsModule,
    HttpModule.register({ timeout: 5000, maxRedirects: 0 }),
  ],
  controllers: [AuditController, SecurityAlertController],
  providers: [
    AuditService,
    AuditCheckpointService,
    SecurityAlertService,
    SecurityAlertDispatcher,
  ],
  exports: [AuditService, AuditCheckpointService],
})
export class AuditModule {}
