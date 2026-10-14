import {
  Injectable,
  Logger,
  OnApplicationShutdown,
  OnModuleInit,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DataSource, QueryRunner } from 'typeorm';

@Injectable()
export class RuntimeSingletonLeaseService
  implements OnModuleInit, OnApplicationShutdown
{
  private readonly logger = new Logger(RuntimeSingletonLeaseService.name);
  private readonly enabled: boolean;
  private queryRunner?: QueryRunner;

  constructor(
    configService: ConfigService,
    private readonly dataSource: DataSource,
  ) {
    this.enabled =
      configService.get<string>('BACKEND_SINGLETON_LEASE_ENABLED', 'true') !==
      'false';
  }

  async onModuleInit(): Promise<void> {
    if (!this.enabled) return;
    const queryRunner = this.dataSource.createQueryRunner();
    await queryRunner.connect();
    try {
      const result: unknown = await queryRunner.query(
        "SELECT pg_try_advisory_lock(hashtext('pam-backend-runtime')) AS acquired",
      );
      const firstRow: unknown = Array.isArray(result) ? result[0] : undefined;
      const acquired =
        typeof firstRow === 'object' &&
        firstRow !== null &&
        'acquired' in firstRow &&
        firstRow.acquired === true;
      if (!acquired) {
        throw new Error(
          'Another PAM backend instance owns the runtime lease. Active access sessions require a single backend instance.',
        );
      }
      this.queryRunner = queryRunner;
      this.logger.log('Acquired singleton runtime lease');
    } catch (error) {
      await queryRunner.release();
      throw error;
    }
  }

  async onApplicationShutdown(): Promise<void> {
    const queryRunner = this.queryRunner;
    this.queryRunner = undefined;
    if (!queryRunner) return;
    try {
      await queryRunner.query(
        "SELECT pg_advisory_unlock(hashtext('pam-backend-runtime'))",
      );
    } finally {
      await queryRunner.release();
    }
  }
}
