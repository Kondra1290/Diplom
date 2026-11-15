import { Injectable, OnApplicationShutdown } from '@nestjs/common';
import type { RequestListener } from 'node:http';
import { createServer, type Server } from 'node:https';

import { TrustedDeviceAccessService } from './trusted-device-access.service';
import {
  startTrustedDeviceAuthServer,
  type TrustedDeviceAuthServerOptions,
} from './trusted-device-auth.server';
import { TrustedUserPortalManager } from './trusted-user-portal';
import { UserCertificateSelectionService } from './user-certificate-selection.service';
import { TLS12_AEAD_SERVER_OPTIONS } from '../security/tls-policy';

export interface TrustedDeviceAuthLifecycleOptions extends TrustedDeviceAuthServerOptions {
  userPortalRequestListener?: RequestListener;
  userPortalCa?: Buffer;
  userPortalLifetimeMs?: number;
  userPortalHost?: string;
  browserPortalPort?: number;
  browserPortalHost?: string;
  onUserPortalServer?: (server: Server) => void;
}

@Injectable()
export class TrustedDeviceAuthLifecycleService implements OnApplicationShutdown {
  private server?: Server;
  private browserPortal?: Server;
  private userPortals?: TrustedUserPortalManager;

  constructor(
    private readonly access: TrustedDeviceAccessService,
    private readonly userCertificates: UserCertificateSelectionService,
  ) {}

  start(options: TrustedDeviceAuthLifecycleOptions): void {
    if (this.server) {
      throw new Error('Отдельный mTLS-контур устройства уже запущен');
    }
    const {
      userPortalRequestListener,
      userPortalCa,
      userPortalLifetimeMs,
      userPortalHost,
      browserPortalPort,
      browserPortalHost,
      onUserPortalServer,
      ...serverOptions
    } = options;
    if (userPortalRequestListener) {
      this.userPortals = new TrustedUserPortalManager({
        host: userPortalHost,
        key: options.key,
        cert: options.cert,
        ca: userPortalCa ?? options.ca,
        requestListener: userPortalRequestListener,
        lifetimeMs: userPortalLifetimeMs ?? 481 * 60_000,
        onServer: onUserPortalServer,
      });
      serverOptions.createUserLoginUrl = (baseLoginUrl) =>
        this.userPortals!.open(baseLoginUrl);
      if (browserPortalPort) {
        this.browserPortal = createServer(
          {
            key: options.key,
            cert: options.cert,
            ...TLS12_AEAD_SERVER_OPTIONS,
          },
          userPortalRequestListener,
        );
        this.browserPortal.requestTimeout = 30_000;
        this.browserPortal.headersTimeout = 10_000;
        this.browserPortal.listen({
          port: browserPortalPort,
          host: browserPortalHost,
          ipv6Only: false,
        });
        onUserPortalServer?.(this.browserPortal);
      }
    }
    serverOptions.listAllowedUserCertificateSerials = () =>
      this.userCertificates.listAllowedSerials();
    this.server = startTrustedDeviceAuthServer(this.access, serverOptions);
  }

  async onApplicationShutdown(): Promise<void> {
    await this.userPortals?.closeAll();
    this.userPortals = undefined;
    await this.closeServer(this.browserPortal);
    this.browserPortal = undefined;
    const server = this.server;
    this.server = undefined;
    await this.closeServer(server);
  }

  private async closeServer(server?: Server): Promise<void> {
    if (!server?.listening) return;
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
      server.closeAllConnections();
    });
  }
}
