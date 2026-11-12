import { randomBytes } from 'node:crypto';

import {
  Body,
  Controller,
  Delete,
  Get,
  Ip,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  Query,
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
import type { ActiveMailSession } from './access.service';
import { createMailClientPage } from './mail-client-page';
import { MailResourceConnectorService } from './mail-resource-connector.service';
import type {
  MailAttachmentDownload,
  SendMailInput,
} from './mail-resource-connector.service';

@Controller('mail/:sessionId')
@UseGuards(ClientCertificateGuard)
export class MailResourceController {
  constructor(
    private readonly accessService: AccessService,
    private readonly mailConnector: MailResourceConnectorService,
  ) {}

  @Get()
  async page(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Ip() ipAddress: string,
    @Res() response: Response,
  ): Promise<void> {
    await this.accessService.requireMailSession(
      identity,
      serial,
      sessionId,
      ipAddress,
    );
    const nonce = randomBytes(18).toString('base64url');
    response.setHeader('Cache-Control', 'no-store, max-age=0');
    response.setHeader('Pragma', 'no-cache');
    response.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'`,
    );
    response.type('html').send(createMailClientPage(sessionId, nonce));
  }

  @Get('api/profile')
  profile(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'GET',
      'profile',
      ipAddress,
      (session) =>
        Promise.resolve({
          ...this.mailConnector.profile(session.targetSession),
          expiresAt: session.expiresAt?.toISOString() ?? null,
        }),
    );
  }

  @Get('api/folders')
  folders(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Query('parent') parent: string | undefined,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'GET',
      'folders',
      ipAddress,
      (session) =>
        this.mailConnector.listFolders(session.targetSession, parent),
    );
  }

  @Post('api/folders')
  createFolder(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'POST',
      'folders',
      ipAddress,
      (session) =>
        this.mailConnector.createFolder(
          session.targetSession,
          body.displayName,
          typeof body.parentFolderId === 'string'
            ? body.parentFolderId
            : undefined,
        ),
    );
  }

  @Patch('api/folders/:folderId')
  renameFolder(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('folderId') folderId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'PATCH',
      'folders',
      ipAddress,
      (session) =>
        this.mailConnector.renameFolder(
          session.targetSession,
          folderId,
          body.displayName,
        ),
    );
  }

  @Delete('api/folders/:folderId')
  deleteFolder(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('folderId') folderId: string,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'DELETE',
      'folders',
      ipAddress,
      (session) =>
        this.mailConnector.deleteFolder(session.targetSession, folderId),
    );
  }

  @Get('api/messages')
  messages(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Query('folder') folder: string,
    @Query('offset') offset: string | undefined,
    @Query('q') query: string | undefined,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'GET',
      'messages',
      ipAddress,
      (session) =>
        this.mailConnector.listMessages(
          session.targetSession,
          folder || 'inbox',
          Number(offset ?? 0),
          query,
        ),
    );
  }

  @Post('api/messages/send')
  send(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Body() body: SendMailInput,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'POST',
      'messages/send',
      ipAddress,
      (session) => this.mailConnector.send(session.targetSession, body),
    );
  }

  @Get('api/messages/:messageId')
  message(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('messageId') messageId: string,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'GET',
      'message',
      ipAddress,
      (session) =>
        this.mailConnector.getMessage(session.targetSession, messageId),
    );
  }

  @Patch('api/messages/:messageId')
  updateMessage(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('messageId') messageId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'PATCH',
      'message',
      ipAddress,
      (session) =>
        this.mailConnector.updateMessage(
          session.targetSession,
          messageId,
          body,
        ),
    );
  }

  @Delete('api/messages/:messageId')
  deleteMessage(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('messageId') messageId: string,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'DELETE',
      'message',
      ipAddress,
      (session) =>
        this.mailConnector.deleteMessage(session.targetSession, messageId),
    );
  }

  @Post('api/messages/:messageId/move')
  moveMessage(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('messageId') messageId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'POST',
      'message/move',
      ipAddress,
      (session) =>
        this.mailConnector.moveMessage(
          session.targetSession,
          messageId,
          body.destinationId,
        ),
    );
  }

  @Post('api/messages/:messageId/copy')
  copyMessage(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('messageId') messageId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'POST',
      'message/copy',
      ipAddress,
      (session) =>
        this.mailConnector.moveMessage(
          session.targetSession,
          messageId,
          body.destinationId,
          true,
        ),
    );
  }

  @Post('api/messages/:messageId/reply')
  reply(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('messageId') messageId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.respond(
      identity,
      serial,
      sessionId,
      messageId,
      'reply',
      body,
      ipAddress,
    );
  }

  @Post('api/messages/:messageId/reply-all')
  replyAll(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('messageId') messageId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.respond(
      identity,
      serial,
      sessionId,
      messageId,
      'replyAll',
      body,
      ipAddress,
    );
  }

  @Post('api/messages/:messageId/forward')
  forward(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('messageId') messageId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.respond(
      identity,
      serial,
      sessionId,
      messageId,
      'forward',
      body,
      ipAddress,
    );
  }

  @Get('api/messages/:messageId/attachments')
  attachments(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('messageId') messageId: string,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'GET',
      'attachments',
      ipAddress,
      (session) =>
        this.mailConnector.listAttachments(session.targetSession, messageId),
    );
  }

  @Get('api/messages/:messageId/attachments/:attachmentId/content')
  async attachmentContent(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('messageId') messageId: string,
    @Param('attachmentId') attachmentId: string,
    @Ip() ipAddress: string,
    @Res() response: Response,
  ): Promise<void> {
    const attachment = await this.run<MailAttachmentDownload>(
      identity,
      serial,
      sessionId,
      'GET',
      'attachment/content',
      ipAddress,
      (session) =>
        this.mailConnector.downloadAttachment(
          session.targetSession,
          messageId,
          attachmentId,
        ),
    );
    const safeName = attachment.name.replace(/[\r\n"]/g, '_');
    response.setHeader('Cache-Control', 'no-store');
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('Content-Type', attachment.contentType);
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="${safeName}"; filename*=UTF-8''${encodeURIComponent(attachment.name)}`,
    );
    response.send(attachment.content);
  }

  @Get('api/categories')
  categories(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'GET',
      'categories',
      ipAddress,
      (session) => this.mailConnector.listCategories(session.targetSession),
    );
  }

  @Post('api/categories')
  createCategory(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'POST',
      'categories',
      ipAddress,
      (session) =>
        this.mailConnector.createCategory(session.targetSession, body),
    );
  }

  @Patch('api/categories/:categoryId')
  updateCategory(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('categoryId') categoryId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'PATCH',
      'categories',
      ipAddress,
      (session) =>
        this.mailConnector.updateCategory(
          session.targetSession,
          categoryId,
          body,
        ),
    );
  }

  @Delete('api/categories/:categoryId')
  deleteCategory(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('categoryId') categoryId: string,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'DELETE',
      'categories',
      ipAddress,
      (session) =>
        this.mailConnector.deleteCategory(session.targetSession, categoryId),
    );
  }

  @Get('api/rules')
  rules(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'GET',
      'rules',
      ipAddress,
      (session) => this.mailConnector.listRules(session.targetSession),
    );
  }

  @Post('api/rules')
  createRule(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'POST',
      'rules',
      ipAddress,
      (session) => this.mailConnector.createRule(session.targetSession, body),
    );
  }

  @Patch('api/rules/:ruleId')
  updateRule(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('ruleId') ruleId: string,
    @Body() body: Record<string, unknown>,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'PATCH',
      'rules',
      ipAddress,
      (session) =>
        this.mailConnector.updateRule(session.targetSession, ruleId, body),
    );
  }

  @Delete('api/rules/:ruleId')
  deleteRule(
    @ClientIdentity() identity: string,
    @ClientCertificateSerialNumber() serial: string,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
    @Param('ruleId') ruleId: string,
    @Ip() ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'DELETE',
      'rules',
      ipAddress,
      (session) => this.mailConnector.deleteRule(session.targetSession, ruleId),
    );
  }

  private respond(
    identity: string,
    serial: string,
    sessionId: string,
    messageId: string,
    action: 'reply' | 'replyAll' | 'forward',
    body: Record<string, unknown>,
    ipAddress: string,
  ) {
    return this.run(
      identity,
      serial,
      sessionId,
      'POST',
      `message/${action}`,
      ipAddress,
      (session) =>
        this.mailConnector.respond(
          session.targetSession,
          messageId,
          action,
          body,
        ),
    );
  }

  private run<T>(
    identity: string,
    serial: string,
    sessionId: string,
    method: string,
    operationName: string,
    ipAddress: string,
    operation: (session: ActiveMailSession) => Promise<T>,
  ): Promise<T> {
    return this.accessService.runMailOperation(
      identity,
      serial,
      sessionId,
      method,
      operationName,
      operation,
      ipAddress,
    );
  }
}
