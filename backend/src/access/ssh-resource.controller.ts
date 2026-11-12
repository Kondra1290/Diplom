import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { randomBytes } from 'node:crypto';

import {
  Controller,
  Get,
  Ip,
  Param,
  ParseUUIDPipe,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import {
  ClientCertificateSerialNumber,
  ClientIdentity,
} from '../auth/client-identity.decorator';
import { AccessService } from './access.service';
import { SshTerminalGatewayService } from './ssh-terminal-gateway.service';

@Controller('ssh-assets')
@UseGuards(ClientCertificateGuard)
export class SshTerminalAssetController {
  @Get('xterm.js')
  javascript(@Res() response: Response): void {
    response
      .setHeader('Cache-Control', 'public, max-age=86400, immutable')
      .type('application/javascript')
      .send(
        readFileSync(
          resolve(__dirname, '../../node_modules/@xterm/xterm/lib/xterm.js'),
          'utf8',
        ),
      );
  }

  @Get('xterm.css')
  stylesheet(@Res() response: Response): void {
    response
      .setHeader('Cache-Control', 'public, max-age=86400, immutable')
      .type('text/css')
      .send(
        readFileSync(
          resolve(__dirname, '../../node_modules/@xterm/xterm/css/xterm.css'),
          'utf8',
        ),
      );
  }
}

@Controller('ssh/:sessionId')
@UseGuards(ClientCertificateGuard)
export class SshResourceController {
  constructor(
    private readonly accessService: AccessService,
    private readonly terminalGateway: SshTerminalGatewayService,
  ) {}

  @Get()
  async page(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Ip() ipAddress: string,
    @Res() response: Response,
  ): Promise<void> {
    await this.accessService.requireSshSession(
      identity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    const nonce = randomBytes(18).toString('base64url');
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('Referrer-Policy', 'no-referrer');
    response.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; script-src 'self' 'nonce-${nonce}'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    );
    response.type('html').send(this.createPage(sessionId, nonce));
  }

  @Get('ticket')
  ticket(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() certificateSerialNumber: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Ip() ipAddress: string,
  ) {
    return this.terminalGateway.issueTicket(
      identity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
  }

  private createPage(sessionId: string, nonce: string): string {
    return `<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SSH · Password Manager</title><link rel="stylesheet" href="/ssh-assets/xterm.css"><style nonce="${nonce}">html,body{height:100%;margin:0;background:#10151d;color:#edf3fa;font-family:system-ui,sans-serif}body{display:grid;grid-template-rows:auto 1fr}.toolbar{display:flex;align-items:center;justify-content:space-between;padding:10px 16px;background:#182231;border-bottom:1px solid #31445b}.toolbar strong{font-size:14px}.status{font-size:12px;color:#9fb3c8}.status.error{color:#ff8f8f}#terminal{min-height:0;padding:10px}.xterm{height:100%}</style></head><body><header class="toolbar"><strong>Защищённая SSH-сессия</strong><span id="status" class="status">Подключение…</span></header><main id="terminal" aria-label="SSH terminal"></main><script src="/ssh-assets/xterm.js"></script><script nonce="${nonce}">const sessionId=${JSON.stringify(sessionId)};const status=document.getElementById('status');const container=document.getElementById('terminal');const terminal=new Terminal({cursorBlink:true,convertEol:false,fontFamily:'Consolas, monospace',fontSize:15,scrollback:5000,theme:{background:'#10151d',foreground:'#edf3fa',cursor:'#65d6ad'}});terminal.open(container);function dimensions(){return{columns:Math.max(20,Math.min(300,Math.floor(container.clientWidth/9))),rows:Math.max(5,Math.min(120,Math.floor(container.clientHeight/18)))}}const initial=dimensions();terminal.resize(initial.columns,initial.rows);async function connect(){try{const response=await fetch('./ticket',{cache:'no-store'});if(!response.ok)throw new Error('Не удалось получить билет терминала');const payload=await response.json();const protocol=location.protocol==='https:'?'wss:':'ws:';const size=dimensions();const url=new URL(protocol+'//'+location.host+'/ssh/'+sessionId+'/ws');url.searchParams.set('ticket',payload.ticket);url.searchParams.set('columns',String(size.columns));url.searchParams.set('rows',String(size.rows));const socket=new WebSocket(url);socket.binaryType='arraybuffer';socket.addEventListener('open',()=>{status.textContent='Подключено';terminal.focus()});socket.addEventListener('message',event=>{if(event.data instanceof ArrayBuffer)terminal.write(new Uint8Array(event.data));else terminal.write(String(event.data))});socket.addEventListener('close',event=>{status.textContent=event.code===1000?'Сессия завершена':'Соединение закрыто';if(event.code!==1000)status.classList.add('error');terminal.write('\\r\\n\\x1b[33mSSH-сессия завершена.\\x1b[0m\\r\\n')});socket.addEventListener('error',()=>{status.textContent='Ошибка соединения';status.classList.add('error')});terminal.onData(data=>{if(socket.readyState===WebSocket.OPEN)socket.send(JSON.stringify({type:'input',data}))});let resizeTimer;window.addEventListener('resize',()=>{clearTimeout(resizeTimer);resizeTimer=setTimeout(()=>{const next=dimensions();terminal.resize(next.columns,next.rows);if(socket.readyState===WebSocket.OPEN)socket.send(JSON.stringify({type:'resize',columns:next.columns,rows:next.rows}))},100)});window.addEventListener('beforeunload',()=>socket.close(1000,'Page closed'))}catch(error){status.textContent=error.message||String(error);status.classList.add('error')}}void connect();</script></body></html>`;
  }
}
