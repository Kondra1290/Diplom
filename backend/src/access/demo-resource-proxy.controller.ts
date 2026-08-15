import {
  All,
  Controller,
  Param,
  ParseUUIDPipe,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Request, Response } from 'express';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import {
  ClientCertificateSerialNumber,
  ClientIdentity,
} from '../auth/client-identity.decorator';
import { AccessService } from './access.service';

@Controller('demo')
@UseGuards(ClientCertificateGuard)
export class DemoResourceProxyController {
  constructor(private readonly accessService: AccessService) {}

  @All(':sessionId')
  async root(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    await this.handle(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      '',
      request,
      response,
    );
  }

  @All(':sessionId/*path')
  async nested(
    @ClientIdentity() clientIdentity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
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
      sessionId,
      path,
      request,
      response,
    );
  }

  private async handle(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    path: string,
    request: Request,
    response: Response,
  ): Promise<void> {
    const queryIndex = request.originalUrl.indexOf('?');
    const upstream = await this.accessService.proxyDemoResource(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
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

    response.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    );

    if (request.method === 'HEAD' || upstream.status === 204) {
      response.end();
      return;
    }

    response.send(upstream.body);
  }
}
