import { HttpException, Logger } from '@nestjs/common';
import { createServer, type Server } from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';

import type {
  CompleteTokenProofDto,
  SubmitTokenCsrDto,
} from './dto/token-enrollment.dto';
import { TokenEnrollmentService } from './token-enrollment.service';
import { TokenSetupService } from './token-setup.service';
import {
  SoftwareCertificateEnrollmentService,
  type SoftwareCertificateKeyDeclaration,
} from './software-certificate-enrollment.service';
import { TrustedDeviceEnrollmentService } from './trusted-device-enrollment.service';
import { TLS12_AEAD_SERVER_OPTIONS } from '../security/tls-policy';

const enrollmentAgentLogger = new Logger('EnrollmentAgentServer');

export interface EnrollmentAgentServerOptions {
  port: number;
  host?: string;
  key: Buffer;
  cert: Buffer;
}

const uuid =
  '[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const enrollmentRoute = new RegExp(
  `^/enrollment-agent/jobs/(${uuid})(?:/(claim|csr|proof|abort))?$`,
  'i',
);
const setupCompleteRoute = new RegExp(`^/token-setup/(${uuid})/complete$`, 'i');
const softwareCertificateRoute = new RegExp(
  `^/software-certificate/jobs/(${uuid})/(claim|csr|complete|abort)$`,
  'i',
);
const trustedDeviceRoute = new RegExp(
  `^/trusted-device-enrollment/jobs/(${uuid})/(csr|complete|installed|failed)$`,
  'i',
);

export function startEnrollmentAgentServer(
  enrollmentService: TokenEnrollmentService,
  setupService: TokenSetupService,
  softwareCertificates: SoftwareCertificateEnrollmentService,
  trustedDevices: TrustedDeviceEnrollmentService,
  options: EnrollmentAgentServerOptions,
): Server {
  const server = createServer(
    {
      key: options.key,
      cert: options.cert,
      requestCert: false,
      ...TLS12_AEAD_SERVER_OPTIONS,
    },
    (request, response) =>
      void handleRequest(
        enrollmentService,
        setupService,
        softwareCertificates,
        trustedDevices,
        request,
        response,
      ),
  );
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.listen(options.port, options.host, () => {
    enrollmentAgentLogger.log(
      `Интерфейс службы регистрации аппаратных токенов доступен на ${options.host ?? '0.0.0.0'}:${options.port}`,
    );
  });
  return server;
}

async function handleRequest(
  enrollmentService: TokenEnrollmentService,
  setupService: TokenSetupService,
  softwareCertificates: SoftwareCertificateEnrollmentService,
  trustedDevices: TrustedDeviceEnrollmentService,
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  setSecurityHeaders(response);
  try {
    if (request.method === 'GET' && request.url === '/health') {
      writeJson(response, 200, await setupService.health());
      return;
    }
    const trustedDeviceMatch = (request.url ?? '').match(trustedDeviceRoute);
    if (trustedDeviceMatch) {
      requireJsonPost(request);
      const secret = readBearer(request);
      const body = await readJson(request);
      const requestId = trustedDeviceMatch[1];
      if (trustedDeviceMatch[2] === 'csr') {
        writeJson(
          response,
          200,
          await trustedDevices.submitCsr(
            requestId,
            secret,
            stringField(body, 'csrPem', 200, 16_384),
            stringField(body, 'localAgentCsrPem', 200, 16_384),
            request.socket.remoteAddress,
          ),
        );
        return;
      }
      if (trustedDeviceMatch[2] === 'installed') {
        writeJson(
          response,
          200,
          await trustedDevices.reportInstalled(
            requestId,
            secret,
            request.socket.remoteAddress,
          ),
        );
        return;
      }
      if (trustedDeviceMatch[2] === 'failed') {
        writeJson(
          response,
          200,
          await trustedDevices.fail(
            requestId,
            secret,
            optionalStringField(body, 'message', 1, 500),
            request.socket.remoteAddress,
          ),
        );
        return;
      }
      writeJson(
        response,
        200,
        await trustedDevices.complete(
          requestId,
          secret,
          readProof(body),
          request.socket.remoteAddress,
        ),
      );
      return;
    }
    const url = request.url ?? '';
    const softwareCertificateMatch = url.match(softwareCertificateRoute);
    if (softwareCertificateMatch) {
      requireJsonPost(request);
      const secret = readBearer(request);
      const requestId = softwareCertificateMatch[1];
      const operation = softwareCertificateMatch[2];
      const body = await readJson(request);
      if (operation === 'claim') {
        writeJson(
          response,
          200,
          await softwareCertificates.claim(
            requestId,
            secret,
            readProof(body),
            request.socket.remoteAddress,
          ),
        );
        return;
      }
      if (operation === 'csr') {
        writeJson(
          response,
          200,
          await softwareCertificates.submitCsr(
            requestId,
            secret,
            {
              csrPem: stringField(body, 'csrPem', 200, 16_384),
              keyProtection: readSoftwareKeyProtection(body),
            },
            request.socket.remoteAddress,
          ),
        );
        return;
      }
      if (operation === 'complete') {
        writeJson(
          response,
          200,
          await softwareCertificates.complete(
            requestId,
            secret,
            readProof(body),
            request.socket.remoteAddress,
          ),
        );
        return;
      }
      if (operation === 'abort') {
        await softwareCertificates.abort(
          requestId,
          secret,
          optionalStringField(body, 'message', 1, 500),
          request.socket.remoteAddress,
        );
        writeJson(response, 200, { status: 'FAILED' });
        return;
      }
    }
    const enrollmentMatch = url.match(enrollmentRoute);
    if (enrollmentMatch) {
      const secret = readBearer(request);
      const requestId = enrollmentMatch[1];
      const operation = enrollmentMatch[2];
      if (request.method === 'GET' && !operation) {
        writeJson(
          response,
          200,
          await enrollmentService.getAgentJob(requestId, secret),
        );
        return;
      }
      requireJsonPost(request);
      const body = await readJson(request);
      if (operation === 'claim') {
        writeJson(
          response,
          200,
          await enrollmentService.claimEnrollmentRun(
            requestId,
            secret,
            request.socket.remoteAddress,
          ),
        );
        return;
      }
      if (operation === 'csr') {
        const csrInput = readCsrInput(body);
        writeJson(
          response,
          200,
          await enrollmentService.submitCsr(
            requestId,
            secret,
            csrInput,
            request.socket.remoteAddress,
          ),
        );
        return;
      }
      if (operation === 'proof') {
        const proof = readProof(body);
        writeJson(
          response,
          200,
          await enrollmentService.completeProof(
            requestId,
            secret,
            proof,
            request.socket.remoteAddress,
          ),
        );
        return;
      }
      if (operation === 'abort') {
        const failureMessage = optionalStringField(body, 'message', 1, 500);
        writeJson(
          response,
          200,
          await enrollmentService.abortEnrollmentRun(
            requestId,
            secret,
            failureMessage,
            request.socket.remoteAddress,
          ),
        );
        return;
      }
    }
    if (request.method === 'POST' && url === '/token-setup/challenge') {
      requireJsonPost(request);
      const body = await readJson(request);
      const fingerprint = stringField(body, 'publicKeyFingerprint', 43, 43);
      if (!/^[A-Za-z0-9_-]{43}$/.test(fingerprint))
        throw new AgentInputError('Неверный отпечаток открытого ключа');
      writeJson(
        response,
        200,
        await setupService.begin(
          { publicKeyFingerprint: fingerprint },
          request.socket.remoteAddress,
        ),
      );
      return;
    }
    const setupMatch = url.match(setupCompleteRoute);
    if (request.method === 'POST' && setupMatch) {
      requireJsonPost(request);
      writeJson(
        response,
        200,
        await setupService.complete(
          setupMatch[1],
          readProof(await readJson(request)),
          request.socket.remoteAddress,
        ),
      );
      return;
    }
    writeJson(response, 404, {
      message: 'Маршрут службы регистрации аппаратных токенов не найден',
    });
  } catch (error: unknown) {
    if (error instanceof AgentInputError) {
      writeJson(response, error.statusCode, { message: error.message });
    } else if (error instanceof HttpException) {
      const payload = error.getResponse();
      writeJson(
        response,
        error.getStatus(),
        typeof payload === 'string' ? { message: payload } : payload,
      );
    } else {
      enrollmentAgentLogger.error(
        error instanceof Error ? error.stack : String(error),
      );
      writeJson(response, 500, {
        message:
          process.env.PAM_LOCAL_DEVELOPMENT_MODE?.trim().toLowerCase() ===
            'true' && error instanceof Error
            ? `Операция службы регистрации аппаратных токенов завершилась ошибкой: ${error.message}`
            : 'Операция службы регистрации аппаратных токенов завершилась ошибкой',
      });
    }
  }
}

function readBearer(request: IncomingMessage): string {
  const authorization = request.headers.authorization ?? '';
  const value = authorization.startsWith('Bearer ')
    ? authorization.slice(7).trim()
    : '';
  if (!/^[A-Za-z0-9_-]{43}$/.test(value))
    throw new AgentInputError(
      'Требуется одноразовый билет службы регистрации аппаратных токенов',
      401,
    );
  return value;
}

function requireJsonPost(request: IncomingMessage): void {
  if (request.method !== 'POST')
    throw new AgentInputError('Method not allowed', 405);
  if (request.headers['content-type']?.split(';')[0] !== 'application/json') {
    throw new AgentInputError('Content-Type must be application/json', 415);
  }
}

function readCsrInput(body: Record<string, unknown>): SubmitTokenCsrDto {
  const assuranceLevel = stringField(body, 'assuranceLevel', 1, 64);
  if (
    ![
      'REMOVABLE_KEY_CONTAINER',
      'HARDWARE_CRYPTOGRAPHIC_KEY',
      'UNKNOWN',
    ].includes(assuranceLevel)
  ) {
    throw new AgentInputError('Недопустимый уровень доверия токена');
  }
  const deviceSerial = optionalStringField(body, 'deviceSerial', 3, 128);
  return {
    manufacturer: stringField(body, 'manufacturer', 3, 128),
    model: stringField(body, 'model', 1, 128),
    deviceSerial,
    providerName: stringField(body, 'providerName', 3, 256),
    containerId: stringField(body, 'containerId', 1, 512),
    assuranceLevel: assuranceLevel as SubmitTokenCsrDto['assuranceLevel'],
    csrPem: stringField(body, 'csrPem', 200, 16_384),
  };
}

function readProof(body: Record<string, unknown>): CompleteTokenProofDto {
  const challenge = stringField(body, 'challenge', 16, 4096);
  const signature = stringField(body, 'signature', 16, 8192);
  if (!isBase64(challenge) || !isBase64(signature))
    throw new AgentInputError('Challenge или подпись имеют неверный формат');
  return { challenge, signature };
}

function readSoftwareKeyProtection(
  body: Record<string, unknown>,
): SoftwareCertificateKeyDeclaration {
  const value = body.keyProtection;
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new AgentInputError(
      'Требуется описание защиты закрытого ключа пользователя',
    );
  }
  const declaration = value as Record<string, unknown>;
  const format = stringField(declaration, 'format', 1, 64);
  const platform = stringField(declaration, 'platform', 1, 16);
  if (format !== 'PAM_TPM_DECLARATION_V1') {
    throw new AgentInputError('Неподдерживаемый формат описания TPM-ключа');
  }
  if (!['WINDOWS', 'LINUX'].includes(platform)) {
    throw new AgentInputError('Неподдерживаемая платформа TPM-ключа');
  }
  if (declaration.hardwareBacked !== true || declaration.exportable !== false) {
    throw new AgentInputError(
      'Закрытый ключ должен быть аппаратным и неэкспортируемым',
    );
  }
  return {
    format,
    platform: platform as SoftwareCertificateKeyDeclaration['platform'],
    provider: stringField(declaration, 'provider', 3, 128),
    hardwareBacked: true,
    exportable: false,
    keyReference: stringField(declaration, 'keyReference', 1, 512),
  };
}

function stringField(
  body: Record<string, unknown>,
  name: string,
  minimum: number,
  maximum: number,
): string {
  const value = body[name];
  if (
    typeof value !== 'string' ||
    value.length < minimum ||
    value.length > maximum
  )
    throw new AgentInputError(`Поле ${name} имеет недопустимый размер`);
  return value;
}

function optionalStringField(
  body: Record<string, unknown>,
  name: string,
  minimum: number,
  maximum: number,
): string | undefined {
  return body[name] === undefined
    ? undefined
    : stringField(body, name, minimum, maximum);
}

class AgentInputError extends Error {
  constructor(
    message: string,
    readonly statusCode = 400,
  ) {
    super(message);
  }
}

async function readJson(
  request: IncomingMessage,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk)
      ? chunk
      : Buffer.from(chunk as Uint8Array);
    size += buffer.length;
    if (size > 24 * 1024)
      throw new AgentInputError('Request is too large', 413);
    chunks.push(buffer);
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
    if (!value || typeof value !== 'object' || Array.isArray(value))
      throw new Error();
    return value as Record<string, unknown>;
  } catch {
    throw new AgentInputError('Request body must be valid JSON');
  }
}

function isBase64(value: string): boolean {
  return /^[A-Za-z0-9+/]+={0,2}$/.test(value);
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
