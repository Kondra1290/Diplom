import { Injectable, OnApplicationShutdown } from '@nestjs/common';
import type { Server } from 'node:https';

import {
  startEnrollmentAgentServer,
  type EnrollmentAgentServerOptions,
} from './enrollment-agent.server';
import { TokenEnrollmentService } from './token-enrollment.service';
import { TokenSetupService } from './token-setup.service';
import { SoftwareCertificateEnrollmentService } from './software-certificate-enrollment.service';
import { TrustedDeviceEnrollmentService } from './trusted-device-enrollment.service';

@Injectable()
export class EnrollmentAgentLifecycleService implements OnApplicationShutdown {
  private server?: Server;

  constructor(
    private readonly tokenEnrollmentService: TokenEnrollmentService,
    private readonly tokenSetupService: TokenSetupService,
    private readonly softwareCertificateEnrollmentService: SoftwareCertificateEnrollmentService,
    private readonly trustedDeviceEnrollmentService: TrustedDeviceEnrollmentService,
  ) {}

  start(options: EnrollmentAgentServerOptions): void {
    if (this.server) {
      throw new Error(
        'Интерфейс службы регистрации аппаратных токенов уже запущен',
      );
    }
    this.server = startEnrollmentAgentServer(
      this.tokenEnrollmentService,
      this.tokenSetupService,
      this.softwareCertificateEnrollmentService,
      this.trustedDeviceEnrollmentService,
      options,
    );
  }

  async onApplicationShutdown(): Promise<void> {
    const server = this.server;
    this.server = undefined;
    if (!server?.listening) return;
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  }
}
