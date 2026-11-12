import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AuditModule } from '../audit/audit.module';
import { AuthModule } from '../auth/auth.module';
import { IntegrationsModule } from '../integrations/integrations.module';
import { LdapModule } from '../ldap/ldap.module';
import { ResourceModule } from '../resources/resource.module';
import { AccessRequest } from './access-request.entity';
import { AccessApproval } from './access-approval.entity';
import { AccessApprovalService } from './access-approval.service';
import { AccessApprovalAdminController } from './access-approval-admin.controller';
import { AccessApprovalApproverController } from './access-approval-approver.controller';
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
import { ConnectorProfileRegistryService } from './connector-profile-registry.service';
import { FormCookieConnectorService } from './form-cookie-connector.service';
import { FormCookieProxyController } from './form-cookie-proxy.controller';
import { ResourceOperationService } from './resource-operation.service';
import { PostgresSessionOperationService } from './postgres-session-operation.service';
import { PostgresManagedAccountService } from './postgres-managed-account.service';
import { AccessRequestOrchestratorService } from './access-request-orchestrator.service';
import { SshResourceConnectorService } from './ssh-resource-connector.service';
import {
  SshResourceController,
  SshTerminalAssetController,
} from './ssh-resource.controller';
import { SshTerminalGatewayService } from './ssh-terminal-gateway.service';
import { MailResourceConnectorService } from './mail-resource-connector.service';
import { MailResourceController } from './mail-resource.controller';

@Module({
  imports: [
    TypeOrmModule.forFeature([AccessRequest, AccessApproval]),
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
    FormCookieProxyController,
    PostgresResourceController,
    SshResourceController,
    SshTerminalAssetController,
    MailResourceController,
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
    ConnectorProfileRegistryService,
    FormCookieConnectorService,
    AccessApprovalService,
    ResourceOperationService,
    PostgresSessionOperationService,
    PostgresManagedAccountService,
    AccessRequestOrchestratorService,
    SshResourceConnectorService,
    SshTerminalGatewayService,
    MailResourceConnectorService,
  ],
  exports: [
    AccessSessionService,
    DemoResourceConnectorService,
    DemoResourceDependencyAdapterService,
    GrafanaConnectorService,
    PostgresResourceConnectorService,
    TargetMtlsHttpService,
    ConnectorProfileRegistryService,
    FormCookieConnectorService,
    SshResourceConnectorService,
    MailResourceConnectorService,
  ],
})
export class AccessModule {}
