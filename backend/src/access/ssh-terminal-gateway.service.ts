import { randomBytes } from 'node:crypto';
import type { IncomingMessage, Server as HttpServer } from 'node:http';
import type { Duplex } from 'node:stream';
import { TLSSocket } from 'node:tls';

import { Injectable, Logger, OnModuleDestroy } from '@nestjs/common';
import { WebSocket, WebSocketServer } from 'ws';

import { extractClientCertificateIdentity } from '../auth/client-certificate.guard';
import { normalizeCertificateSerialNumber } from '../auth/certificate-serial';
import {
  readCookieValue,
  TRUSTED_DEVICE_SESSION_COOKIE,
  TrustedDeviceAccessService,
} from '../auth/trusted-device-access.service';
import { UserCertificateSelectionService } from '../auth/user-certificate-selection.service';
import { AccessService, type ActiveSshSession } from './access.service';
import { SshResourceConnectorService } from './ssh-resource-connector.service';

interface TerminalTicket {
  sessionId: string;
  identity: string;
  certificateSerialNumber: string;
  expiresAt: number;
}

interface TerminalMessage {
  type: 'input' | 'resize';
  data?: string;
  columns?: number;
  rows?: number;
}

@Injectable()
export class SshTerminalGatewayService implements OnModuleDestroy {
  private readonly logger = new Logger(SshTerminalGatewayService.name);
  private readonly tickets = new Map<string, TerminalTicket>();
  private readonly webSocketServer = new WebSocketServer({
    noServer: true,
    maxPayload: 64 * 1024,
  });
  private readonly servers = new Set<HttpServer>();
  private readonly upgradeHandler = (
    request: IncomingMessage,
    socket: Duplex,
    head: Buffer,
  ) => {
    void this.handleUpgrade(request, socket, head);
  };

  constructor(
    private readonly accessService: AccessService,
    private readonly sshConnector: SshResourceConnectorService,
    private readonly trustedDevices: TrustedDeviceAccessService,
    private readonly allowedCertificates: UserCertificateSelectionService,
  ) {}

  attach(server: HttpServer): void {
    if (this.servers.has(server)) return;
    this.servers.add(server);
    server.on('upgrade', this.upgradeHandler);
    server.once('close', () => {
      server.off('upgrade', this.upgradeHandler);
      this.servers.delete(server);
    });
  }

  async issueTicket(
    identity: string,
    certificateSerialNumber: string,
    sessionId: string,
    ipAddress?: string,
  ): Promise<{ ticket: string; expiresAt: string }> {
    await this.accessService.requireSshSession(
      identity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    this.removeExpiredTickets();
    for (const [value, existing] of this.tickets) {
      if (existing.sessionId === sessionId) this.tickets.delete(value);
    }
    while (this.tickets.size >= 1000) {
      const oldest = this.tickets.keys().next().value as string | undefined;
      if (!oldest) break;
      this.tickets.delete(oldest);
    }
    const ticket = randomBytes(32).toString('base64url');
    const expiresAt = Date.now() + 30_000;
    this.tickets.set(ticket, {
      sessionId,
      identity,
      certificateSerialNumber,
      expiresAt,
    });
    return { ticket, expiresAt: new Date(expiresAt).toISOString() };
  }

  onModuleDestroy(): void {
    for (const server of this.servers) {
      server.off('upgrade', this.upgradeHandler);
    }
    this.servers.clear();
    this.tickets.clear();
    this.webSocketServer.close();
  }

  private async handleUpgrade(
    request: IncomingMessage,
    socket: Duplex,
    head: Buffer,
  ): Promise<void> {
    const reject = (status: number, reason: string) => {
      socket.write(
        `HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`,
      );
      socket.destroy();
    };

    let url: URL;
    try {
      url = new URL(request.url ?? '/', 'https://localhost');
    } catch {
      reject(400, 'Bad Request');
      return;
    }

    const match = /^\/ssh\/([0-9a-f-]{36})\/ws$/i.exec(url.pathname);
    if (!match) {
      reject(404, 'Not Found');
      return;
    }

    const origin = request.headers.origin;
    if (!origin || !this.isAllowedOrigin(origin, request.headers.host)) {
      reject(403, 'Forbidden');
      return;
    }

    const ticketValue = url.searchParams.get('ticket') ?? '';
    const ticket = this.tickets.get(ticketValue);
    this.tickets.delete(ticketValue);
    if (
      !ticket ||
      ticket.expiresAt < Date.now() ||
      ticket.sessionId !== match[1]
    ) {
      reject(401, 'Unauthorized');
      return;
    }

    try {
      await this.authenticateUpgradeRequest(request, ticket);
    } catch {
      reject(401, 'Unauthorized');
      return;
    }

    const identity = ticket.identity;
    const serialNumber = ticket.certificateSerialNumber;

    let session: ActiveSshSession;
    try {
      session = await this.accessService.requireSshSession(
        identity,
        serialNumber,
        ticket.sessionId,
        request.socket.remoteAddress,
      );
    } catch {
      reject(403, 'Forbidden');
      return;
    }
    if (session.targetSession.shell && !session.targetSession.shell.destroyed) {
      reject(409, 'Conflict');
      return;
    }

    const columns = Number(url.searchParams.get('columns'));
    const rows = Number(url.searchParams.get('rows'));
    this.webSocketServer.handleUpgrade(request, socket, head, (webSocket) => {
      void this.bindTerminal(webSocket, session, identity, serialNumber, {
        columns,
        rows,
      });
    });
  }

  private async authenticateUpgradeRequest(
    request: IncomingMessage,
    ticket: TerminalTicket,
  ): Promise<void> {
    const tlsSocket = request.socket;
    if (tlsSocket instanceof TLSSocket && tlsSocket.authorized) {
      const certificate = tlsSocket.getPeerCertificate();
      const identity = extractClientCertificateIdentity(certificate);
      const serialNumber = normalizeCertificateSerialNumber(
        certificate.serialNumber ?? '',
      );
      if (
        identity === ticket.identity &&
        serialNumber === ticket.certificateSerialNumber
      ) {
        return;
      }
      throw new Error('Client certificate does not match terminal ticket');
    }

    const token = readCookieValue(
      request.headers.cookie,
      process.env.TRUSTED_DEVICE_SESSION_COOKIE ??
        TRUSTED_DEVICE_SESSION_COOKIE,
    );
    if (!token) {
      throw new Error('Trusted workstation session is missing');
    }
    const session = await this.trustedDevices.authenticateSession(
      token,
      request.socket.remoteAddress,
    );
    const serialNumber = normalizeCertificateSerialNumber(
      session.userCertificateSerial,
    );
    if (
      session.username.toLowerCase() !== ticket.identity.toLowerCase() ||
      serialNumber !== ticket.certificateSerialNumber
    ) {
      throw new Error('Trusted workstation session does not match ticket');
    }
    if (
      !(await this.allowedCertificates.listAllowedSerials()).includes(
        serialNumber,
      )
    ) {
      throw new Error('User certificate is no longer active');
    }
  }
  private async bindTerminal(
    webSocket: WebSocket,
    session: ActiveSshSession,
    identity: string,
    certificateSerialNumber: string,
    dimensions: { columns: number; rows: number },
  ): Promise<void> {
    let finalized = false;
    const finalize = async () => {
      if (finalized) return;
      finalized = true;
      await this.accessService
        .closeSession(identity, certificateSerialNumber, session.id)
        .catch((error: unknown) =>
          this.logger.warn(
            `Could not close SSH session ${session.id}: ${
              error instanceof Error ? error.message : String(error)
            }`,
          ),
        );
    };

    webSocket.once('close', () => void finalize());
    webSocket.once('error', () => void finalize());

    try {
      const shell = await this.sshConnector.openShell(
        session.targetSession,
        dimensions.columns,
        dimensions.rows,
      );
      if (webSocket.readyState !== WebSocket.OPEN) {
        shell.close();
        await finalize();
        return;
      }
      shell.on('data', (data: Buffer) => {
        if (webSocket.readyState === WebSocket.OPEN) {
          webSocket.send(data, { binary: true });
        }
      });
      shell.stderr.on('data', (data: Buffer) => {
        if (webSocket.readyState === WebSocket.OPEN) {
          webSocket.send(data, { binary: true });
        }
      });
      const finishShell = (reason: string) => {
        if (webSocket.readyState === WebSocket.OPEN) {
          webSocket.close(1000, reason);
        }
        void finalize();
      };
      shell.once('exit', () => finishShell('SSH shell exited'));
      shell.once('close', () => finishShell('SSH shell closed'));
      shell.once('error', () => {
        if (webSocket.readyState === WebSocket.OPEN) {
          webSocket.close(1011, 'SSH shell error');
        }
      });
      webSocket.on('message', (raw, isBinary) => {
        if (isBinary) {
          webSocket.close(1003, 'Binary client messages are not supported');
          return;
        }
        try {
          const encoded = Array.isArray(raw)
            ? Buffer.concat(raw)
            : Buffer.isBuffer(raw)
              ? raw
              : Buffer.from(raw);
          const message = JSON.parse(
            encoded.toString('utf8'),
          ) as TerminalMessage;
          if (message.type === 'input') {
            if (
              typeof message.data !== 'string' ||
              message.data.length > 8192
            ) {
              throw new Error('Invalid terminal input');
            }
            shell.write(message.data);
          } else if (message.type === 'resize') {
            this.sshConnector.resizeShell(
              session.targetSession,
              Number(message.columns),
              Number(message.rows),
            );
          } else {
            throw new Error('Unsupported terminal message');
          }
        } catch {
          webSocket.close(1007, 'Invalid terminal message');
        }
      });
    } catch (error: unknown) {
      this.logger.warn(
        `Could not attach SSH terminal ${session.id}: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
      webSocket.close(1011, 'SSH terminal could not be opened');
      await finalize();
    }
  }

  private removeExpiredTickets(): void {
    const now = Date.now();
    for (const [value, ticket] of this.tickets) {
      if (ticket.expiresAt < now) this.tickets.delete(value);
    }
  }

  private allowedOrigins(): Set<string> {
    const backendPort = Number(process.env.PORT ?? 3000);
    return new Set(
      (
        process.env.BACKEND_ORIGINS ??
        `https://localhost:${backendPort},https://127.0.0.1:${backendPort}`
      )
        .split(',')
        .map((value) => value.trim())
        .filter(Boolean),
    );
  }

  private isAllowedOrigin(origin: string, host?: string): boolean {
    if (this.allowedOrigins().has(origin)) return true;
    try {
      const parsed = new URL(origin);
      return parsed.protocol === 'https:' && parsed.host === host;
    } catch {
      return false;
    }
  }
}
