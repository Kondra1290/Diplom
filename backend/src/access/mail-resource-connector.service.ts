import { Buffer } from 'node:buffer';

import {
  BadGatewayException,
  BadRequestException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

import { Resource } from '../resources/resource.entity';
import { SensitiveCredential } from './sensitive-credential';
import { MailSessionState } from './target-session-state';

type JsonRecord = Record<string, unknown>;

export interface MailFolderSummary {
  id: string;
  displayName: string;
  parentFolderId: string | null;
  childFolderCount: number;
  totalItemCount: number;
  unreadItemCount: number;
}

export interface MailMessageSummary {
  id: string;
  subject: string;
  senderName: string;
  senderAddress: string;
  receivedDateTime: string;
  sentDateTime: string | null;
  bodyPreview: string;
  isRead: boolean;
  hasAttachments: boolean;
  importance: string;
  categories: string[];
  conversationId: string | null;
  isDraft: boolean;
  flag: unknown;
}

export interface MailMessagePage {
  messages: MailMessageSummary[];
  nextOffset: number | null;
}

export interface MailMessageDetail extends MailMessageSummary {
  body: { contentType: 'text'; content: string };
  toRecipients: MailRecipient[];
  ccRecipients: MailRecipient[];
  bccRecipients: MailRecipient[];
  replyTo: MailRecipient[];
}

export interface MailRecipient {
  name: string;
  address: string;
}

export interface MailAttachmentSummary {
  id: string;
  name: string;
  contentType: string;
  size: number;
  isInline: boolean;
}

export interface MailAttachmentDownload extends MailAttachmentSummary {
  content: Buffer;
}

export interface SendMailInput {
  subject?: unknown;
  body?: unknown;
  to?: unknown;
  cc?: unknown;
  bcc?: unknown;
  attachments?: unknown;
  saveToSentItems?: unknown;
}

@Injectable()
export class MailResourceConnectorService {
  private readonly tenant: string;
  private readonly clientId: string;
  private readonly clientSecret: string;
  private readonly scopes: string;
  private readonly timeoutMs: number;
  private readonly maxAttachmentBytes: number;

  constructor(private readonly configService: ConfigService) {
    this.tenant = this.configService
      .get<string>('MICROSOFT_TENANT_ID', 'organizations')
      .trim();
    this.clientId = this.configService
      .get<string>('MICROSOFT_CLIENT_ID', '')
      .trim();
    this.clientSecret = this.configService
      .get<string>('MICROSOFT_CLIENT_SECRET', '')
      .trim();
    this.scopes = this.configService
      .get<string>(
        'MICROSOFT_MAIL_SCOPES',
        'openid profile email offline_access User.Read Mail.ReadWrite Mail.Send MailboxSettings.ReadWrite',
      )
      .trim();
    this.timeoutMs = this.readInteger(
      'MAIL_GRAPH_TIMEOUT_MS',
      15_000,
      1_000,
      60_000,
    );
    this.maxAttachmentBytes = this.readInteger(
      'MAIL_MAX_ATTACHMENT_BYTES',
      10 * 1024 * 1024,
      1,
      25 * 1024 * 1024,
    );
  }

  async createSession(
    resource: Resource,
    credentials: SensitiveCredential,
  ): Promise<MailSessionState> {
    this.requireConfiguration();
    this.requireTarget(resource);

    return credentials.withPlaintext(async (mailbox, refreshToken) => {
      const normalizedMailbox = this.normalizeEmail(mailbox);
      const token = await this.exchangeRefreshToken(refreshToken);
      const state: MailSessionState = {
        kind: 'mail-client',
        provider: 'microsoft',
        mailbox: normalizedMailbox,
        displayName: normalizedMailbox,
        accessToken: this.secretBuffer(token.accessToken),
        refreshToken: this.secretBuffer(token.refreshToken ?? refreshToken),
        accessTokenExpiresAt: Date.now() + token.expiresIn * 1000,
      };

      try {
        const profile = await this.graph<JsonRecord>(state, '/me', {
          query: { $select: 'displayName,mail,userPrincipalName' },
        });
        const returnedMailbox = this.normalizeEmail(
          this.scalar(profile.mail, this.scalar(profile.userPrincipalName)),
        );
        if (returnedMailbox !== normalizedMailbox) {
          throw new ServiceUnavailableException(
            'Microsoft account does not match the mailbox registered in Vault',
          );
        }
        state.displayName = this.scalar(profile.displayName, normalizedMailbox);
        return state;
      } catch (error: unknown) {
        state.accessToken.fill(0);
        state.refreshToken.fill(0);
        throw error;
      }
    });
  }

  profile(state: MailSessionState) {
    return {
      provider: state.provider,
      mailbox: state.mailbox,
      displayName: state.displayName,
    };
  }

  async listFolders(
    state: MailSessionState,
    parentFolderId?: string,
  ): Promise<MailFolderSummary[]> {
    const base = parentFolderId
      ? `/me/mailFolders/${this.id(parentFolderId)}/childFolders`
      : '/me/mailFolders';
    const result = await this.graph<JsonRecord>(state, base, {
      query: {
        includeHiddenFolders: 'false',
        $top: '100',
        $select:
          'id,displayName,parentFolderId,childFolderCount,totalItemCount,unreadItemCount',
      },
    });
    return this.array(result.value).map((item) => this.folder(item));
  }

  async createFolder(
    state: MailSessionState,
    displayName: unknown,
    parentFolderId?: string,
  ): Promise<MailFolderSummary> {
    const name = this.text(displayName, 'Название папки', 1, 128);
    const path = parentFolderId
      ? `/me/mailFolders/${this.id(parentFolderId)}/childFolders`
      : '/me/mailFolders';
    return this.folder(
      await this.graph<JsonRecord>(state, path, {
        method: 'POST',
        body: { displayName: name },
      }),
    );
  }

  async renameFolder(
    state: MailSessionState,
    folderId: string,
    displayName: unknown,
  ): Promise<MailFolderSummary> {
    return this.folder(
      await this.graph<JsonRecord>(
        state,
        `/me/mailFolders/${this.id(folderId)}`,
        {
          method: 'PATCH',
          body: {
            displayName: this.text(displayName, 'Название папки', 1, 128),
          },
        },
      ),
    );
  }

  async deleteFolder(state: MailSessionState, folderId: string): Promise<void> {
    await this.graph(state, `/me/mailFolders/${this.id(folderId)}`, {
      method: 'DELETE',
    });
  }

  async listMessages(
    state: MailSessionState,
    folderId: string,
    offset = 0,
    query?: string,
  ): Promise<MailMessagePage> {
    if (!Number.isSafeInteger(offset) || offset < 0 || offset > 100_000) {
      throw new BadRequestException('Некорректная позиция списка писем');
    }
    const top = 50;
    const params: Record<string, string> = {
      $top: String(top),
      $skip: String(offset),
      $orderby: 'receivedDateTime desc',
      $select:
        'id,subject,sender,receivedDateTime,sentDateTime,bodyPreview,isRead,hasAttachments,importance,categories,conversationId,isDraft,flag',
    };
    const normalizedQuery = query?.trim();
    if (normalizedQuery) {
      params['$search'] = `"${normalizedQuery.replace(/["\\]/g, ' ')}"`;
      delete params['$orderby'];
    }
    const result = await this.graph<JsonRecord>(
      state,
      `/me/mailFolders/${this.id(folderId)}/messages`,
      { query: params },
    );
    const messages = this.array(result.value).map((item) => this.message(item));
    return {
      messages,
      nextOffset:
        typeof result['@odata.nextLink'] === 'string' ? offset + top : null,
    };
  }

  async getMessage(
    state: MailSessionState,
    messageId: string,
  ): Promise<MailMessageDetail> {
    const item = await this.graph<JsonRecord>(
      state,
      `/me/messages/${this.id(messageId)}`,
      {
        headers: { Prefer: 'outlook.body-content-type="text"' },
        query: {
          $select:
            'id,subject,sender,receivedDateTime,sentDateTime,bodyPreview,body,isRead,hasAttachments,importance,categories,conversationId,isDraft,flag,toRecipients,ccRecipients,bccRecipients,replyTo',
        },
      },
    );
    return {
      ...this.message(item),
      body: {
        contentType: 'text',
        content: this.scalar(this.record(item.body).content),
      },
      toRecipients: this.recipients(item.toRecipients),
      ccRecipients: this.recipients(item.ccRecipients),
      bccRecipients: this.recipients(item.bccRecipients),
      replyTo: this.recipients(item.replyTo),
    };
  }

  async updateMessage(
    state: MailSessionState,
    messageId: string,
    input: JsonRecord,
  ): Promise<MailMessageSummary> {
    const body: JsonRecord = {};
    if (typeof input.isRead === 'boolean') body.isRead = input.isRead;
    if (['low', 'normal', 'high'].includes(String(input.importance))) {
      body.importance = input.importance;
    }
    if (Array.isArray(input.categories)) {
      body.categories = input.categories
        .filter((value): value is string => typeof value === 'string')
        .map((value) => value.trim())
        .filter(Boolean)
        .slice(0, 25);
    }
    if (input.flag === null || this.isRecord(input.flag))
      body.flag = input.flag;
    if (Object.keys(body).length === 0) {
      throw new BadRequestException('Нет поддерживаемых изменений письма');
    }
    return this.message(
      await this.graph<JsonRecord>(
        state,
        `/me/messages/${this.id(messageId)}`,
        {
          method: 'PATCH',
          body,
        },
      ),
    );
  }

  async moveMessage(
    state: MailSessionState,
    messageId: string,
    destinationId: unknown,
    copy = false,
  ): Promise<MailMessageSummary> {
    return this.message(
      await this.graph<JsonRecord>(
        state,
        `/me/messages/${this.id(messageId)}/${copy ? 'copy' : 'move'}`,
        {
          method: 'POST',
          body: {
            destinationId: this.text(destinationId, 'Папка назначения', 1, 512),
          },
        },
      ),
    );
  }

  async deleteMessage(
    state: MailSessionState,
    messageId: string,
  ): Promise<void> {
    await this.graph(state, `/me/messages/${this.id(messageId)}`, {
      method: 'DELETE',
    });
  }

  async send(state: MailSessionState, input: SendMailInput): Promise<void> {
    const message = this.outboundMessage(input);
    await this.graph(state, '/me/sendMail', {
      method: 'POST',
      body: {
        message,
        saveToSentItems: input.saveToSentItems !== false,
      },
    });
  }

  async respond(
    state: MailSessionState,
    messageId: string,
    action: 'reply' | 'replyAll' | 'forward',
    input: JsonRecord,
  ): Promise<void> {
    const body: JsonRecord = {
      comment: this.text(input.comment ?? '', 'Текст ответа', 0, 100_000),
    };
    if (action === 'forward') {
      body.toRecipients = this.recipientPayload(input.to, true);
    }
    await this.graph(state, `/me/messages/${this.id(messageId)}/${action}`, {
      method: 'POST',
      body,
    });
  }

  async listAttachments(
    state: MailSessionState,
    messageId: string,
  ): Promise<MailAttachmentSummary[]> {
    const result = await this.graph<JsonRecord>(
      state,
      `/me/messages/${this.id(messageId)}/attachments`,
      { query: { $select: 'id,name,contentType,size,isInline' } },
    );
    return this.array(result.value).map((item) => this.attachment(item));
  }

  async downloadAttachment(
    state: MailSessionState,
    messageId: string,
    attachmentId: string,
  ): Promise<MailAttachmentDownload> {
    const metadata = await this.graph<JsonRecord>(
      state,
      `/me/messages/${this.id(messageId)}/attachments/${this.id(attachmentId)}`,
      { query: { $select: 'id,name,contentType,size,isInline' } },
    );
    const attachment = this.attachment(metadata);
    if (attachment.size > this.maxAttachmentBytes) {
      throw new BadRequestException('Вложение превышает разрешённый размер');
    }
    const content = await this.graphBuffer(
      state,
      `/me/messages/${this.id(messageId)}/attachments/${this.id(attachmentId)}/$value`,
    );
    return { ...attachment, content };
  }

  async listCategories(state: MailSessionState): Promise<JsonRecord[]> {
    const result = await this.graph<JsonRecord>(
      state,
      '/me/outlook/masterCategories',
    );
    return this.array(result.value);
  }

  async createCategory(state: MailSessionState, input: JsonRecord) {
    return this.graph<JsonRecord>(state, '/me/outlook/masterCategories', {
      method: 'POST',
      body: {
        displayName: this.text(input.displayName, 'Название категории', 1, 255),
        color: this.categoryColor(input.color),
      },
    });
  }

  async updateCategory(
    state: MailSessionState,
    categoryId: string,
    input: JsonRecord,
  ) {
    return this.graph<JsonRecord>(
      state,
      `/me/outlook/masterCategories/${this.id(categoryId)}`,
      { method: 'PATCH', body: { color: this.categoryColor(input.color) } },
    );
  }

  async deleteCategory(
    state: MailSessionState,
    categoryId: string,
  ): Promise<void> {
    await this.graph(
      state,
      `/me/outlook/masterCategories/${this.id(categoryId)}`,
      {
        method: 'DELETE',
      },
    );
  }

  async listRules(state: MailSessionState): Promise<JsonRecord[]> {
    const result = await this.graph<JsonRecord>(
      state,
      '/me/mailFolders/inbox/messageRules',
    );
    return this.array(result.value);
  }

  async createRule(state: MailSessionState, input: JsonRecord) {
    return this.graph<JsonRecord>(state, '/me/mailFolders/inbox/messageRules', {
      method: 'POST',
      body: this.rule(input),
    });
  }

  async updateRule(state: MailSessionState, ruleId: string, input: JsonRecord) {
    return this.graph<JsonRecord>(
      state,
      `/me/mailFolders/inbox/messageRules/${this.id(ruleId)}`,
      { method: 'PATCH', body: this.rule(input) },
    );
  }

  async deleteRule(state: MailSessionState, ruleId: string): Promise<void> {
    await this.graph(
      state,
      `/me/mailFolders/inbox/messageRules/${this.id(ruleId)}`,
      {
        method: 'DELETE',
      },
    );
  }

  private outboundMessage(input: SendMailInput): JsonRecord {
    const attachments = Array.isArray(input.attachments)
      ? input.attachments.map((value) => {
          const item = this.record(value);
          const name = this.text(item.name, 'Имя вложения', 1, 255);
          const contentBytes = this.text(
            item.contentBytes,
            'Содержимое вложения',
            1,
            40_000_000,
          );
          const decodedSize = Buffer.byteLength(contentBytes, 'base64');
          if (decodedSize > this.maxAttachmentBytes) {
            throw new BadRequestException(
              `Вложение ${name} превышает разрешённый размер`,
            );
          }
          return {
            '@odata.type': '#microsoft.graph.fileAttachment',
            name,
            contentType: this.text(
              item.contentType ?? 'application/octet-stream',
              'MIME-тип',
              1,
              255,
            ),
            contentBytes,
          };
        })
      : [];
    return {
      subject: this.text(input.subject ?? '', 'Тема', 0, 998),
      body: {
        contentType: 'Text',
        content: this.text(input.body ?? '', 'Текст письма', 0, 100_000),
      },
      toRecipients: this.recipientPayload(input.to, true),
      ccRecipients: this.recipientPayload(input.cc, false),
      bccRecipients: this.recipientPayload(input.bcc, false),
      attachments,
    };
  }

  private recipientPayload(value: unknown, required: boolean): JsonRecord[] {
    const values = Array.isArray(value) ? value : [];
    const recipients = values.slice(0, 500).map((item) => {
      const record = this.record(item);
      const address = this.normalizeEmail(String(record.address ?? item));
      return {
        emailAddress: {
          address,
          ...(typeof record.name === 'string' && record.name.trim()
            ? { name: record.name.trim().slice(0, 255) }
            : {}),
        },
      };
    });
    if (required && recipients.length === 0) {
      throw new BadRequestException('Укажите хотя бы одного получателя');
    }
    return recipients;
  }

  private rule(input: JsonRecord): JsonRecord {
    const allowed = new Set([
      'displayName',
      'sequence',
      'isEnabled',
      'conditions',
      'exceptions',
      'actions',
    ]);
    const result: JsonRecord = {};
    for (const [key, value] of Object.entries(input)) {
      if (allowed.has(key)) result[key] = value;
    }
    if (typeof result.displayName === 'string') {
      result.displayName = this.text(
        result.displayName,
        'Название правила',
        1,
        255,
      );
    }
    if (!result.displayName && !('isEnabled' in result)) {
      throw new BadRequestException('Правило не содержит поддерживаемых полей');
    }
    return result;
  }

  private categoryColor(value: unknown): string {
    const color = this.scalar(value, 'preset0');
    if (color === 'none' || /^preset(?:[0-9]|1[0-9]|2[0-4])$/i.test(color)) {
      return color;
    }
    throw new BadRequestException('Некорректный цвет категории');
  }

  private async graph<T = void>(
    state: MailSessionState,
    path: string,
    options: {
      method?: string;
      query?: Record<string, string>;
      body?: unknown;
      headers?: Record<string, string>;
    } = {},
  ): Promise<T> {
    const response = await this.graphResponse(state, path, options);
    if (response.status === 204 || response.status === 202)
      return undefined as T;
    return (await response.json()) as T;
  }

  private async graphBuffer(
    state: MailSessionState,
    path: string,
  ): Promise<Buffer> {
    const response = await this.graphResponse(state, path);
    const length = Number(response.headers.get('content-length') ?? 0);
    if (length > this.maxAttachmentBytes) {
      throw new BadRequestException('Вложение превышает разрешённый размер');
    }
    const data = Buffer.from(await response.arrayBuffer());
    if (data.length > this.maxAttachmentBytes) {
      data.fill(0);
      throw new BadRequestException('Вложение превышает разрешённый размер');
    }
    return data;
  }

  private async graphResponse(
    state: MailSessionState,
    path: string,
    options: {
      method?: string;
      query?: Record<string, string>;
      body?: unknown;
      headers?: Record<string, string>;
    } = {},
  ): Promise<Response> {
    await this.refreshAccessTokenIfNeeded(state);
    const url = new URL(`https://graph.microsoft.com/v1.0${path}`);
    for (const [key, value] of Object.entries(options.query ?? {})) {
      url.searchParams.set(key, value);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let authorization = `Bearer ${state.accessToken.toString('utf8')}`;
    try {
      const response = await fetch(url, {
        method: options.method ?? 'GET',
        headers: {
          Accept: 'application/json',
          Authorization: authorization,
          ...(options.body === undefined
            ? {}
            : { 'Content-Type': 'application/json' }),
          ...options.headers,
        },
        body:
          options.body === undefined ? undefined : JSON.stringify(options.body),
        redirect: 'error',
        signal: controller.signal,
      });
      if (!response.ok) {
        const error = (await response.json().catch(() => ({}))) as JsonRecord;
        const message = this.scalar(
          this.record(error.error).message,
          `HTTP ${response.status}`,
        );
        throw new BadGatewayException(
          `Microsoft Graph: ${message.slice(0, 500)}`,
        );
      }
      return response;
    } catch (error: unknown) {
      if (
        error instanceof BadGatewayException ||
        error instanceof BadRequestException
      )
        throw error;
      throw new ServiceUnavailableException('Microsoft Graph недоступен');
    } finally {
      clearTimeout(timer);
      authorization = '';
    }
  }

  private async refreshAccessTokenIfNeeded(
    state: MailSessionState,
  ): Promise<void> {
    if (state.accessTokenExpiresAt - Date.now() > 60_000) return;
    let refreshToken = state.refreshToken.toString('utf8');
    try {
      const refreshed = await this.exchangeRefreshToken(refreshToken);
      state.accessToken.fill(0);
      state.accessToken = this.secretBuffer(refreshed.accessToken);
      state.accessTokenExpiresAt = Date.now() + refreshed.expiresIn * 1000;
      if (refreshed.refreshToken) {
        state.refreshToken.fill(0);
        state.refreshToken = this.secretBuffer(refreshed.refreshToken);
      }
    } finally {
      refreshToken = '';
    }
  }

  private async exchangeRefreshToken(refreshToken: string): Promise<{
    accessToken: string;
    refreshToken?: string;
    expiresIn: number;
  }> {
    const url = `https://login.microsoftonline.com/${encodeURIComponent(this.tenant)}/oauth2/v2.0/token`;
    const form = new URLSearchParams({
      client_id: this.clientId,
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      scope: this.scopes,
    });
    if (this.clientSecret) form.set('client_secret', this.clientSecret);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form,
        redirect: 'error',
        signal: controller.signal,
      });
      const payload = (await response.json()) as JsonRecord;
      if (!response.ok || typeof payload.access_token !== 'string') {
        throw new ServiceUnavailableException(
          `Microsoft OAuth: ${this.scalar(payload.error_description, this.scalar(payload.error, 'token exchange failed')).slice(0, 500)}`,
        );
      }
      return {
        accessToken: payload.access_token,
        refreshToken:
          typeof payload.refresh_token === 'string'
            ? payload.refresh_token
            : undefined,
        expiresIn: Math.max(60, Number(payload.expires_in ?? 3600)),
      };
    } catch (error: unknown) {
      if (error instanceof ServiceUnavailableException) throw error;
      throw new ServiceUnavailableException('Microsoft OAuth недоступен');
    } finally {
      clearTimeout(timer);
      form.set('client_secret', '');
      form.set('refresh_token', '');
    }
  }

  private requireConfiguration(): void {
    if (!this.clientId || !/^[A-Za-z0-9._-]+$/.test(this.tenant)) {
      throw new ServiceUnavailableException(
        'Microsoft mail broker is not configured',
      );
    }
  }

  private requireTarget(resource: Resource): void {
    let url: URL;
    try {
      url = new URL(resource.targetUrl ?? '');
    } catch {
      throw new BadRequestException('Некорректный Microsoft Graph URL');
    }
    if (
      resource.connectorType !== 'mail_broker' ||
      url.origin !== 'https://graph.microsoft.com' ||
      url.pathname.replace(/\/+$/, '') !== '/v1.0' ||
      url.search ||
      url.username ||
      url.password
    ) {
      throw new BadRequestException(
        'Mail broker accepts only https://graph.microsoft.com/v1.0/',
      );
    }
  }

  private message(item: JsonRecord): MailMessageSummary {
    const sender = this.record(this.record(item.sender).emailAddress);
    return {
      id: this.scalar(item.id),
      subject: this.scalar(item.subject, '(без темы)'),
      senderName: this.scalar(sender.name, this.scalar(sender.address)),
      senderAddress: this.scalar(sender.address),
      receivedDateTime: this.scalar(item.receivedDateTime),
      sentDateTime: item.sentDateTime ? this.scalar(item.sentDateTime) : null,
      bodyPreview: this.scalar(item.bodyPreview),
      isRead: item.isRead === true,
      hasAttachments: item.hasAttachments === true,
      importance: this.scalar(item.importance, 'normal'),
      categories: Array.isArray(item.categories)
        ? item.categories.filter(
            (value): value is string => typeof value === 'string',
          )
        : [],
      conversationId: item.conversationId
        ? this.scalar(item.conversationId)
        : null,
      isDraft: item.isDraft === true,
      flag: item.flag ?? null,
    };
  }

  private folder(item: JsonRecord): MailFolderSummary {
    return {
      id: this.scalar(item.id),
      displayName: this.scalar(item.displayName),
      parentFolderId: item.parentFolderId
        ? this.scalar(item.parentFolderId)
        : null,
      childFolderCount: Number(item.childFolderCount ?? 0),
      totalItemCount: Number(item.totalItemCount ?? 0),
      unreadItemCount: Number(item.unreadItemCount ?? 0),
    };
  }

  private attachment(item: JsonRecord): MailAttachmentSummary {
    return {
      id: this.scalar(item.id),
      name: this.scalar(item.name, 'attachment'),
      contentType: this.scalar(item.contentType, 'application/octet-stream'),
      size: Number(item.size ?? 0),
      isInline: item.isInline === true,
    };
  }

  private recipients(value: unknown): MailRecipient[] {
    return this.array(value).map((item) => {
      const email = this.record(item.emailAddress);
      return {
        name: this.scalar(email.name),
        address: this.scalar(email.address),
      };
    });
  }

  private normalizeEmail(value: string): string {
    const normalized = value.trim().toLowerCase();
    if (
      normalized.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)
    ) {
      throw new BadRequestException('Некорректный адрес Microsoft mailbox');
    }
    return normalized;
  }

  private id(value: string): string {
    if (
      !value ||
      value.length > 2048 ||
      [...value].some((character) => character.charCodeAt(0) < 32)
    ) {
      throw new BadRequestException(
        'Некорректный идентификатор Microsoft Graph',
      );
    }
    return encodeURIComponent(value);
  }

  private scalar(value: unknown, fallback = ''): string {
    return typeof value === 'string' ||
      typeof value === 'number' ||
      typeof value === 'boolean'
      ? String(value)
      : fallback;
  }

  private text(
    value: unknown,
    label: string,
    min: number,
    max: number,
  ): string {
    if (typeof value !== 'string' || value.length < min || value.length > max) {
      throw new BadRequestException(`Некорректное поле: ${label}`);
    }
    return value;
  }

  private readInteger(
    name: string,
    fallback: number,
    min: number,
    max: number,
  ): number {
    const value = Number(this.configService.get<string>(name) ?? fallback);
    if (!Number.isSafeInteger(value) || value < min || value > max) {
      throw new Error(`${name} must be an integer between ${min} and ${max}`);
    }
    return value;
  }

  private secretBuffer(value: string): Buffer {
    const buffer = Buffer.allocUnsafeSlow(Buffer.byteLength(value, 'utf8'));
    buffer.write(value, 'utf8');
    return buffer;
  }

  private array(value: unknown): JsonRecord[] {
    return Array.isArray(value)
      ? value.filter((item): item is JsonRecord => this.isRecord(item))
      : [];
  }

  private record(value: unknown): JsonRecord {
    return this.isRecord(value) ? value : {};
  }

  private isRecord(value: unknown): value is JsonRecord {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
  }
}
