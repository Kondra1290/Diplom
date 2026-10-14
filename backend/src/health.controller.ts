import { Controller, Get, ServiceUnavailableException } from '@nestjs/common';
import { DataSource } from 'typeorm';

@Controller('health')
export class HealthController {
  constructor(private readonly dataSource: DataSource) {}

  @Get('live')
  liveness() {
    return {
      status: 'ok',
      version: process.env.APP_VERSION ?? '0.0.1',
      uptimeSeconds: Math.floor(process.uptime()),
    };
  }

  @Get('ready')
  async readiness() {
    try {
      const rows: Array<{ version: string }> = await this.dataSource.query(
        'SELECT version FROM schema_migrations ORDER BY applied_at DESC LIMIT 1',
      );
      return {
        status: 'ready',
        database: 'available',
        migration: rows[0]?.version ?? null,
      };
    } catch {
      throw new ServiceUnavailableException('Backend is not ready');
    }
  }
}
