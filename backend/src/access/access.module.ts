import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AuditModule } from '../audit/audit.module';
import { AuthModule } from '../auth/auth.module';
import { IntegrationsModule } from '../integrations/integrations.module';
import { LdapModule } from '../ldap/ldap.module';
import { ResourceModule } from '../resources/resource.module';
import { AccessRequest } from './access-request.entity';
import { AccessApproval } from './access-approval.entity';
import { JitAccountLease } from './jit-account-lease.entity';
import { AccessApprovalService } from './access-approval.service';
import { AccessApprovalAdminController } from './access-approval-admin.controller';
import { AccessApprovalApproverController } from './access-approval-approver.controller';
import { PostgresJitAccountService } from './postgres-jit-account.service';
import { AccessRequestService } from './access-request.service';
import { AccessSessionService } from './access-session.service';
import { AccessController } from './access.controller';
import { AccessService } from './access.service';
import { DemoResourceConnectorService } from './demo-resource-connector.service';
import { DemoResourceDependencyAdapterService } from './demo-resource-dependency-adapter.service';
import { DemoResourceProxyController } from './demo-resource-proxy.controller';
import { GrafanaConnectorService } from './grafana-connector.service';
import { GrafanaProxyController } from './grafana-proxy.controller';
import { PostgresResourceConnectorService } from './postgres-resource-connector.service';
import { PostgresResourceController } from './postgres-resource.controller';
import { TargetMtlsHttpService } from './target-mtls-http.service';
import { WebResourceConnectorService } from './web-resource-connector.service';
import { SessionAccountabilityAdminController } from './session-accountability-admin.controller';

@Module({
  imports: [
    TypeOrmModule.forFeature([AccessRequest, AccessApproval, JitAccountLease]),
    AuditModule,
    AuthModule,
    IntegrationsModule,
    LdapModule,
    ResourceModule,
  ],
  controllers: [
    AccessController,
    DemoResourceProxyController,
    GrafanaProxyController,
    PostgresResourceController,
    AccessApprovalAdminController,
    AccessApprovalApproverController,
    SessionAccountabilityAdminController,
  ],
  providers: [
    AccessService,
    AccessRequestService,
    AccessSessionService,
    TargetMtlsHttpService,
    DemoResourceConnectorService,
    DemoResourceDependencyAdapterService,
    GrafanaConnectorService,
    PostgresResourceConnectorService,
    WebResourceConnectorService,
    AccessApprovalService,
    PostgresJitAccountService,
  ],
  exports: [
    AccessSessionService,
    DemoResourceConnectorService,
    DemoResourceDependencyAdapterService,
    GrafanaConnectorService,
    PostgresResourceConnectorService,
    TargetMtlsHttpService,
  ],
})
export class AccessModule {}
