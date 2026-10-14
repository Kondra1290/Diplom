import { Global, Module } from '@nestjs/common';

import { RuntimeSingletonLeaseService } from './runtime-singleton-lease.service';

@Global()
@Module({
  providers: [RuntimeSingletonLeaseService],
  exports: [RuntimeSingletonLeaseService],
})
export class RuntimeModule {}
