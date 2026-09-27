import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { EnrollmentStation } from '../admin/token-enrollment.entity';
import { AdministratorStationBindingService } from './administrator-station-binding.service';
import { AdministratorStationGuard } from './administrator-station.guard';

@Module({
  imports: [TypeOrmModule.forFeature([EnrollmentStation])],
  providers: [AdministratorStationBindingService, AdministratorStationGuard],
  exports: [AdministratorStationBindingService, AdministratorStationGuard],
})
export class AdministratorStationModule {}
