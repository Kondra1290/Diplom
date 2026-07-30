import { Module } from '@nestjs/common';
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

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      cache: true,
      envFilePath: '.env',
    }),
    TypeOrmModule.forRootAsync({
      inject: [ConfigService],
      useFactory: (configService: ConfigService) => ({
        type: 'postgres' as const,
        host: configService.getOrThrow<string>('PGHOST'),
        port: Number(configService.getOrThrow<string>('PGPORT')),
        username: configService.getOrThrow<string>('PGUSER'),
        password: configService.getOrThrow<string>('PGPASSWORD'),
        database: configService.getOrThrow<string>('PGDATABASE'),
        autoLoadEntities: true,
        synchronize:
          configService.get<string>('NODE_ENV') !== 'production' &&
          configService.get<string>('DB_SYNCHRONIZE', 'true') === 'true',
        logging: false,
        retryAttempts: 3,
      }),
    }),
    IntegrationsModule,
    AdminModule,
    AccessModule,
    AuditModule,
    LdapModule,
    ResourceModule,
  ],
  controllers: [AppController],
  providers: [AppService],
})
export class AppModule {}
