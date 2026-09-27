import { HttpException, Logger } from '@nestjs/common';
import { createServer, type Server } from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';

import { EnrollmentStationOnboardingService } from './enrollment-station-onboarding.service';

interface BootstrapServerOptions {
  port: number;
  host?: string;
  key: Buffer;
  cert: Buffer;
}

const requestIdPattern =
  /^\/station-bootstrap\/([0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\/(csr|proof)$/i;

export function startEnrollmentStationBootstrapServer(
  service: EnrollmentStationOnboardingService,
  options: BootstrapServerOptions,
): Server {
  const logger = new Logger('EnrollmentStationBootstrap');
  const server = createServer(
    {
      key: options.key,
      cert: options.cert,
      requestCert: false,
      minVersion: 'TLSv1.2',
    },
    (request, response) => {
      void handleRequest(service, request, response);
    },
  );
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.listen(options.port, options.host, () => {
    logger.log(
      `Remote Enrollment Station bootstrap is listening on ${options.host ?? '0.0.0.0'}:${options.port}`,
    );
  });
  return server;
}

async function handleRequest(
  service: EnrollmentStationOnboardingService,
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  setSecurityHeaders(response);
  if (request.method === 'GET' && request.url === '/health') {
    writeJson(response, 200, { status: 'ok' });
    return;
  }
  const match = request.url?.match(requestIdPattern);
  if (request.method !== 'POST' || !match) {
    writeJson(response, 404, { message: 'Bootstrap route not found' });
    return;
  }
  if (request.headers['content-type']?.split(';')[0] !== 'application/json') {
    writeJson(response, 415, {
      message: 'Content-Type must be application/json',
    });
    return;
  }
  const authorization = request.headers.authorization ?? '';
  const bootstrapCode = authorization.startsWith('Bearer ')
    ? authorization.slice('Bearer '.length).trim()
    : '';
  if (!bootstrapCode || bootstrapCode.length > 256) {
    writeJson(response, 401, { message: 'Bootstrap authorization required' });
    return;
  }
  try {
    const body = await readJson(request);
    const requestId = match[1];
    const operation = match[2];
    const ipAddress = request.socket.remoteAddress;
    if (operation === 'csr') {
      const csrPem = typeof body.csrPem === 'string' ? body.csrPem : '';
      if (csrPem.length < 200 || csrPem.length > 16_384) {
        throw new BootstrapInputError('CSR имеет недопустимый размер');
      }
      writeJson(
        response,
        200,
        await service.submitCsr(
          requestId,
          bootstrapCode,
          { csrPem },
          ipAddress,
        ),
      );
      return;
    }
    const challenge = typeof body.challenge === 'string' ? body.challenge : '';
    const signature = typeof body.signature === 'string' ? body.signature : '';
    if (!isBase64(challenge, 16, 4096) || !isBase64(signature, 16, 8192)) {
      throw new BootstrapInputError(
        'Challenge или подпись имеют неверный формат',
      );
    }
    writeJson(
      response,
      200,
      await service.completeProof(
        requestId,
        bootstrapCode,
        { challenge, signature },
        ipAddress,
      ),
    );
  } catch (error: unknown) {
    if (error instanceof BootstrapInputError) {
      writeJson(response, 400, { message: error.message });
      return;
    }
    if (error instanceof HttpException) {
      const payload = error.getResponse();
      writeJson(
        response,
        error.getStatus(),
        typeof payload === 'string' ? { message: payload } : payload,
      );
      return;
    }
    writeJson(response, 500, { message: 'Bootstrap operation failed' });
  }
}

class BootstrapInputError extends Error {}

async function readJson(
  request: IncomingMessage,
): Promise<Record<string, unknown>> {
  const chunks = await new Promise<Buffer[]>((resolve, reject) => {
    const collected: Buffer[] = [];
    let size = 0;
    let failed = false;
    request.on('data', (chunk: unknown) => {
      if (failed) return;
      const buffer =
        typeof chunk === 'string'
          ? Buffer.from(chunk)
          : Buffer.isBuffer(chunk)
            ? Buffer.from(chunk)
            : undefined;
      if (!buffer) {
        failed = true;
        reject(new BootstrapInputError('Request body has an invalid encoding'));
        return;
      }
      size += buffer.length;
      if (size > 24 * 1024) {
        failed = true;
        reject(new BootstrapInputError('Request is too large'));
        return;
      }
      collected.push(buffer);
    });
    request.on('end', () => {
      if (!failed) resolve(collected);
    });
    request.on('error', reject);
  });
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new Error();
    }
    return value as Record<string, unknown>;
  } catch {
    throw new BootstrapInputError('Request body must be valid JSON');
  }
}

function isBase64(value: string, minimum: number, maximum: number): boolean {
  return (
    value.length >= minimum &&
    value.length <= maximum &&
    /^[A-Za-z0-9+/]+={0,2}$/.test(value)
  );
}

function setSecurityHeaders(response: ServerResponse): void {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('Content-Security-Policy', "default-src 'none'");
  response.setHeader('Strict-Transport-Security', 'max-age=31536000');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('X-Frame-Options', 'DENY');
}

function writeJson(
  response: ServerResponse,
  statusCode: number,
  payload: unknown,
): void {
  if (response.writableEnded) return;
  response.statusCode = statusCode;
  response.setHeader('Content-Type', 'application/json; charset=utf-8');
  response.end(JSON.stringify(payload));
}
