import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AuditModule } from '../audit/audit.module';
import { AuthModule } from '../auth/auth.module';
import { IntegrationsModule } from '../integrations/integrations.module';
import { LdapModule } from '../ldap/ldap.module';
import { ResourceModule } from '../resources/resource.module';
import { AccessRequest } from './access-request.entity';
import { AccessRequestService } from './access-request.service';
import { AccessSessionService } from './access-session.service';
import { AccessController } from './access.controller';
import { AccessService } from './access.service';
import { DemoResourceConnectorService } from './demo-resource-connector.service';
import { DemoResourceProxyController } from './demo-resource-proxy.controller';
import { GrafanaConnectorService } from './grafana-connector.service';
import { GrafanaProxyController } from './grafana-proxy.controller';
import { PostgresResourceConnectorService } from './postgres-resource-connector.service';
import { PostgresResourceController } from './postgres-resource.controller';
import { TargetMtlsHttpService } from './target-mtls-http.service';
import { WebResourceConnectorService } from './web-resource-connector.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([AccessRequest]),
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
  ],
  providers: [
    AccessService,
    AccessRequestService,
    AccessSessionService,
    TargetMtlsHttpService,
    DemoResourceConnectorService,
    GrafanaConnectorService,
    PostgresResourceConnectorService,
    WebResourceConnectorService,
  ],
  exports: [
    AccessSessionService,
    DemoResourceConnectorService,
    GrafanaConnectorService,
    PostgresResourceConnectorService,
  ],
})
export class AccessModule {}
