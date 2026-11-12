import { Module } from '@nestjs/common';
import { APP_FILTER } from '@nestjs/core';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { TypeOrmModule } from '@nestjs/typeorm';

import { AccessModule } from './access/access.module';
import { AdminModule } from './admin/admin.module';
import { AppController } from './app.controller';
import { AppService } from './app.service';
import { AuditModule } from './audit/audit.module';
import { IntegrationsModule } from './integrations/integrations.module';
import { LdapModule } from './ldap/ldap.module';
import { ResourceModule } from './resources/resource.module';
import { createPostgresTlsOptions } from './config/postgres-tls';
import { HealthController } from './health.controller';
import { RuntimeModule } from './runtime.module';
import { DiagnosticsModule } from './diagnostics/diagnostics.module';
import { CsrfController } from './security/csrf.controller';
import { AuthorizationDenialAuditFilter } from './audit/authorization-denial-audit.filter';

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      cache: true,
      envFilePath: '.env',
    }),
    TypeOrmModule.forRootAsync({
      inject: [ConfigService],
      useFactory: (configService: ConfigService) => {
        const host = configService.getOrThrow<string>('PGHOST');

        return {
          type: 'postgres' as const,
          host,
          port: Number(configService.getOrThrow<string>('PGPORT')),
          username: configService.getOrThrow<string>('PGUSER'),
          password: configService.getOrThrow<string>('PGPASSWORD'),
          database: configService.getOrThrow<string>('PGDATABASE'),
          autoLoadEntities: true,
          synchronize:
            configService.get<string>('NODE_ENV') !== 'production' &&
            configService.get<string>('DB_SYNCHRONIZE', 'false') === 'true',
          logging: false,
          retryAttempts: 3,
          ssl: createPostgresTlsOptions(configService, host, {
            mode: 'PGSSL_MODE',
            caPath: 'PGSSL_CA_PATH',
            certPath: 'PGSSL_CERT_PATH',
            keyPath: 'PGSSL_KEY_PATH',
            serverName: 'PGSSL_SERVER_NAME',
          }),
        };
      },
    }),
    RuntimeModule,
    IntegrationsModule,
    AdminModule,
    AccessModule,
    AuditModule,
    LdapModule,
    ResourceModule,
    DiagnosticsModule,
  ],
  controllers: [AppController, HealthController, CsrfController],
  providers: [
    AppService,
    {
      provide: APP_FILTER,
      useClass: AuthorizationDenialAuditFilter,
    },
  ],
})
export class AppModule {}
