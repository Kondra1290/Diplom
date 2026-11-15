import { All, Controller, Req, Res, UseGuards } from '@nestjs/common';
import type { Request, Response } from 'express';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import {
  ClientCertificateSerialNumber,
  ClientIdentity,
} from '../auth/client-identity.decorator';
import { AccessService } from './access.service';

@Controller('grafana')
@UseGuards(ClientCertificateGuard)
export class GrafanaProxyController {
  constructor(private readonly accessService: AccessService) {}

  @All()
  async root(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.handle(
      clientIdentity,
      certificateSerialNumber,
      '',
      request,
      response,
    );
  }

  @All('*path')
  async nested(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const pathParameter = request.params.path;
    const path = Array.isArray(pathParameter)
      ? pathParameter.join('/')
      : String(pathParameter ?? '');

    await this.handle(
      clientIdentity,
      certificateSerialNumber,
      path,
      request,
      response,
    );
  }

  private async handle(
    clientIdentity: string,
    certificateSerialNumber: string,
    path: string,
    request: Request,
    response: Response,
  ): Promise<void> {
    const queryIndex = request.originalUrl.indexOf('?');
    const upstream = await this.accessService.proxyGrafana(
      clientIdentity,
      certificateSerialNumber,
      {
        method: request.method,
        path,
        query: queryIndex >= 0 ? request.originalUrl.slice(queryIndex + 1) : '',
        headers: request.headers,
        body: request.body,
      },
      request.ip,
    );

    response.status(upstream.status);

    for (const [name, value] of Object.entries(upstream.headers)) {
      response.setHeader(name, value);
    }

    const hasUpstreamContentSecurityPolicy = Object.keys(upstream.headers).some(
      (name) => name.toLowerCase() === 'content-security-policy',
    );

    if (!hasUpstreamContentSecurityPolicy) {
      // Grafana can attach a per-response nonce to its HTML and CSP. Preserve
      // that upstream policy when configured; this fallback exists only for
      // older installations that have not enabled Grafana CSP yet.
      response.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' wss://localhost:3000; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
      );
    }

    if (request.method === 'HEAD' || upstream.status === 204) {
      response.end();
      return;
    }

    response.send(upstream.body);
  }
}
