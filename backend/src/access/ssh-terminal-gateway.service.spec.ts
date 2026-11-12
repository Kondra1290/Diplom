import { EventEmitter } from 'node:events';

import { WebSocket } from 'ws';

import type { ActiveSshSession } from './access.service';
import { SshTerminalGatewayService } from './ssh-terminal-gateway.service';

describe('SshTerminalGatewayService', () => {
  it('closes the access session when the remote shell exits', async () => {
    const accessService = {
      closeSession: jest.fn().mockResolvedValue(undefined),
    };
    const shell = Object.assign(new EventEmitter(), {
      stderr: new EventEmitter(),
      close: jest.fn(),
      write: jest.fn(),
    });
    const sshConnector = {
      openShell: jest.fn().mockResolvedValue(shell),
      resizeShell: jest.fn(),
    };
    const webSocket = Object.assign(new EventEmitter(), {
      readyState: WebSocket.OPEN,
      close: jest.fn(function (this: { readyState: number }) {
        this.readyState = WebSocket.CLOSING;
      }),
      send: jest.fn(),
    });
    const session = {
      id: '59e66f5d-e101-4d35-b80f-3a5357f9bed3',
      targetSession: { kind: 'ssh-client' },
    } as unknown as ActiveSshSession;
    const service = new SshTerminalGatewayService(
      accessService as never,
      sshConnector as never,
    );

    await (
      service as unknown as {
        bindTerminal(
          socket: WebSocket,
          activeSession: ActiveSshSession,
          identity: string,
          serialNumber: string,
          dimensions: { columns: number; rows: number },
        ): Promise<void>;
      }
    ).bindTerminal(webSocket as unknown as WebSocket, session, 'ivanov', '01', {
      columns: 80,
      rows: 24,
    });

    shell.emit('exit', 0);
    await new Promise((resolve) => setImmediate(resolve));

    expect(webSocket.close).toHaveBeenCalledWith(1000, 'SSH shell exited');
    expect(accessService.closeSession).toHaveBeenCalledWith(
      'ivanov',
      '01',
      session.id,
    );

    service.onModuleDestroy();
  });
});
