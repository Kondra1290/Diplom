import { BadRequestException, Injectable } from '@nestjs/common';

import {
  ConnectorType,
  CONNECTOR_CONTRACTS,
} from './resource-connector-contract';

export type ConnectorProfileCode =
  | 'http-basic-static-v1'
  | 'grafana-v1'
  | 'generic-json-cookie-v1'
  | 'postgres-v1'
  | 'ssh-v1'
  | 'outlook-mail-v1';

export interface ConnectorProfileField {
  name: string;
  label: string;
  kind: 'text' | 'string-list' | 'method-list';
  required: boolean;
  placeholder?: string;
}

export interface ConnectorProfileSummary {
  code: ConnectorProfileCode;
  label: string;
  description: string;
  connectorType: ConnectorType;
  supportedConnectorTypes: ConnectorType[];
  configurable: boolean;
  supportsCredentialRotation: boolean;
  supportsResourceActivityAudit: boolean;
  fields: ConnectorProfileField[];
}

export interface FormCookieConnectorConfig {
  loginPath: string;
  verificationPath: string;
  logoutPath?: string;
  usernameField: string;
  passwordField: string;
  sessionCookieNames: string[];
  allowedPathPrefixes: string[];
  allowedMethods: string[];
}

export type ConnectorProfileConfig = Record<string, string | string[]>;

const PROFILE_DEFINITIONS: readonly ConnectorProfileSummary[] = [
  {
    code: 'http-basic-static-v1',
    label: 'HTTP Basic (статическая страница)',
    description: 'Однократная загрузка HTML, JSON или текста через HTTP Basic.',
    connectorType: 'http_basic',
    supportedConnectorTypes: ['http_basic'],
    configurable: false,
    supportsCredentialRotation: false,
    supportsResourceActivityAudit: false,
    fields: [],
  },
  {
    code: 'grafana-v1',
    label: 'Grafana',
    description: 'Встроенный профиль Grafana с серверной cookie-сессией.',
    connectorType: 'grafana_basic_proxy',
    supportedConnectorTypes: ['grafana_basic_proxy'],
    configurable: false,
    supportsCredentialRotation: true,
    supportsResourceActivityAudit: true,
    fields: [],
  },
  {
    code: 'generic-json-cookie-v1',
    label: 'JSON + Cookie',
    description:
      'Настраиваемый вход POST/JSON, хранение целевой cookie только на backend и проксирование по белому списку; используется также демонстрационным приложением.',
    connectorType: 'form_cookie_proxy',
    supportedConnectorTypes: ['demo_cookie_proxy', 'form_cookie_proxy'],
    configurable: true,
    supportsCredentialRotation: false,
    supportsResourceActivityAudit: true,
    fields: [
      {
        name: 'loginPath',
        label: 'Путь входа',
        kind: 'text',
        required: true,
        placeholder: 'api/login',
      },
      {
        name: 'verificationPath',
        label: 'Путь проверки сессии',
        kind: 'text',
        required: true,
        placeholder: 'api/me',
      },
      {
        name: 'logoutPath',
        label: 'Путь выхода',
        kind: 'text',
        required: false,
        placeholder: 'api/logout',
      },
      {
        name: 'usernameField',
        label: 'JSON-поле логина',
        kind: 'text',
        required: true,
        placeholder: 'username',
      },
      {
        name: 'passwordField',
        label: 'JSON-поле пароля',
        kind: 'text',
        required: true,
        placeholder: 'password',
      },
      {
        name: 'sessionCookieNames',
        label: 'Имена session cookie',
        kind: 'string-list',
        required: true,
        placeholder: 'session_id',
      },
      {
        name: 'allowedPathPrefixes',
        label: 'Разрешённые пути',
        kind: 'string-list',
        required: true,
        placeholder: '/app, /api',
      },
      {
        name: 'allowedMethods',
        label: 'Разрешённые методы',
        kind: 'method-list',
        required: true,
      },
    ],
  },
  {
    code: 'postgres-v1',
    label: 'PostgreSQL broker',
    description: 'Управляемая PostgreSQL-сессия с назначенной учётной записью.',
    connectorType: 'postgres_broker',
    supportedConnectorTypes: ['postgres_broker'],
    configurable: false,
    supportsCredentialRotation: true,
    supportsResourceActivityAudit: true,
    fields: [],
  },
  {
    code: 'ssh-v1',
    label: 'SSH broker',
    description:
      'Управляемая SSH-сессия с web-terminal; реквизиты остаются на backend.',
    connectorType: 'ssh_broker',
    supportedConnectorTypes: ['ssh_broker'],
    configurable: false,
    supportsCredentialRotation: false,
    supportsResourceActivityAudit: true,
    fields: [],
  },
  {
    code: 'outlook-mail-v1',
    label: 'Outlook Mail broker',
    description:
      'Управляемый почтовый клиент Microsoft Graph; OAuth-токены остаются на backend.',
    connectorType: 'mail_broker',
    supportedConnectorTypes: ['mail_broker'],
    configurable: false,
    supportsCredentialRotation: false,
    supportsResourceActivityAudit: true,
    fields: [],
  },
] as const;

const DEFAULT_PROFILES: Record<ConnectorType, ConnectorProfileCode> = {
  http_basic: 'http-basic-static-v1',
  demo_cookie_proxy: 'generic-json-cookie-v1',
  grafana_basic_proxy: 'grafana-v1',
  form_cookie_proxy: 'generic-json-cookie-v1',
  postgres_broker: 'postgres-v1',
  ssh_broker: 'ssh-v1',
  mail_broker: 'outlook-mail-v1',
};

@Injectable()
export class ConnectorProfileRegistryService {
  list(): ConnectorProfileSummary[] {
    return PROFILE_DEFINITIONS.map((profile) => ({
      ...profile,
      supportedConnectorTypes: [...profile.supportedConnectorTypes],
      fields: profile.fields.map((field) => ({ ...field })),
    }));
  }

  defaultCode(connectorType: ConnectorType): ConnectorProfileCode {
    return DEFAULT_PROFILES[connectorType];
  }

  get(code: string): ConnectorProfileSummary {
    const profile = PROFILE_DEFINITIONS.find((item) => item.code === code);

    if (!profile) {
      throw new BadRequestException('Неизвестный профиль коннектора');
    }

    return profile;
  }

  normalize(
    profileCode: string | undefined,
    connectorType: ConnectorType,
    rawConfig: unknown,
  ): { profileCode: ConnectorProfileCode; config: ConnectorProfileConfig } {
    const resolvedCode = profileCode ?? this.defaultCode(connectorType);
    const profile = this.get(resolvedCode);

    if (!profile.supportedConnectorTypes.includes(connectorType)) {
      throw new BadRequestException(
        'Профиль коннектора не соответствует выбранному типу ресурса',
      );
    }

    if (!profile.configurable) {
      if (this.hasConfiguration(rawConfig)) {
        throw new BadRequestException(
          'Встроенный профиль не принимает пользовательскую конфигурацию',
        );
      }

      return { profileCode: profile.code, config: {} };
    }

    if (
      connectorType !== 'demo_cookie_proxy' &&
      connectorType !== 'form_cookie_proxy'
    ) {
      throw new BadRequestException(
        'Профиль JSON + Cookie не соответствует выбранному типу ресурса',
      );
    }

    return {
      profileCode: profile.code,
      config: this.normalizeFormCookieConfig(rawConfig, connectorType),
    };
  }

  formCookieConfig(
    rawConfig: unknown,
    connectorType:
      'demo_cookie_proxy' | 'form_cookie_proxy' = 'form_cookie_proxy',
  ): FormCookieConnectorConfig {
    return this.normalizeFormCookieConfig(
      rawConfig,
      connectorType,
    ) as unknown as FormCookieConnectorConfig;
  }

  private normalizeFormCookieConfig(
    rawConfig: unknown,
    connectorType: 'demo_cookie_proxy' | 'form_cookie_proxy',
  ): ConnectorProfileConfig {
    if (
      connectorType === 'demo_cookie_proxy' &&
      !this.hasConfiguration(rawConfig)
    ) {
      rawConfig = {
        loginPath: 'api/login',
        verificationPath: 'api/me',
        logoutPath: 'api/logout',
        usernameField: 'username',
        passwordField: 'password',
        sessionCookieNames: ['demo_session'],
        allowedPathPrefixes: ['/'],
        allowedMethods: ['GET', 'HEAD', 'POST'],
      };
    }

    if (!this.isRecord(rawConfig)) {
      throw new BadRequestException('Заполните параметры профиля коннектора');
    }

    const allowedKeys = new Set([
      'loginPath',
      'verificationPath',
      'logoutPath',
      'usernameField',
      'passwordField',
      'sessionCookieNames',
      'allowedPathPrefixes',
      'allowedMethods',
    ]);

    if (Object.keys(rawConfig).some((key) => !allowedKeys.has(key))) {
      throw new BadRequestException(
        'Конфигурация профиля содержит неподдерживаемые параметры',
      );
    }

    const loginPath = this.normalizeEndpoint(rawConfig.loginPath, 'путь входа');
    const verificationPath = this.normalizeEndpoint(
      rawConfig.verificationPath,
      'путь проверки сессии',
    );
    const logoutPath = rawConfig.logoutPath
      ? this.normalizeEndpoint(rawConfig.logoutPath, 'путь выхода')
      : undefined;
    const usernameField = this.normalizeFieldName(
      rawConfig.usernameField,
      'JSON-поле логина',
    );
    const passwordField = this.normalizeFieldName(
      rawConfig.passwordField,
      'JSON-поле пароля',
    );

    if (usernameField === passwordField) {
      throw new BadRequestException(
        'JSON-поля логина и пароля должны различаться',
      );
    }

    const sessionCookieNames = this.normalizeStringArray(
      rawConfig.sessionCookieNames,
      'имена session cookie',
      8,
      (value) => /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$/.test(value),
    );
    const allowedPathPrefixes = this.normalizeStringArray(
      rawConfig.allowedPathPrefixes,
      'разрешённые пути',
      32,
      (value) => this.isSafePathPrefix(value),
    );
    const allowedMethodSet = new Set(
      CONNECTOR_CONTRACTS[connectorType].allowedMethods,
    );
    const allowedMethods = this.normalizeStringArray(
      rawConfig.allowedMethods,
      'разрешённые методы',
      allowedMethodSet.size,
      (value) => allowedMethodSet.has(value),
      (value) => value.toUpperCase(),
    );

    return {
      loginPath,
      verificationPath,
      ...(logoutPath ? { logoutPath } : {}),
      usernameField,
      passwordField,
      sessionCookieNames,
      allowedPathPrefixes,
      allowedMethods,
    };
  }

  private normalizeEndpoint(value: unknown, label: string): string {
    if (typeof value !== 'string') {
      throw new BadRequestException(`Укажите ${label}`);
    }

    const normalized = value.trim().replace(/^\/+/, '');

    if (
      !normalized ||
      normalized.length > 512 ||
      !this.isSafeRelativePath(normalized)
    ) {
      throw new BadRequestException(`Некорректный ${label}`);
    }

    return normalized;
  }

  private normalizeFieldName(value: unknown, label: string): string {
    if (
      typeof value !== 'string' ||
      !/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(value.trim())
    ) {
      throw new BadRequestException(`Некорректное значение: ${label}`);
    }

    return value.trim();
  }

  private normalizeStringArray(
    value: unknown,
    label: string,
    maxItems: number,
    predicate: (item: string) => boolean,
    transform: (item: string) => string = (item) => item,
  ): string[] {
    if (!Array.isArray(value)) {
      throw new BadRequestException(`Укажите ${label}`);
    }

    const normalized = [
      ...new Set(
        value
          .filter((item): item is string => typeof item === 'string')
          .map((item) => transform(item.trim()))
          .filter(Boolean),
      ),
    ];

    if (
      normalized.length === 0 ||
      normalized.length > maxItems ||
      normalized.some((item) => !predicate(item))
    ) {
      throw new BadRequestException(`Некорректно указаны ${label}`);
    }

    return normalized;
  }

  private isSafeRelativePath(value: string): boolean {
    if (
      value.includes('?') ||
      value.includes('#') ||
      value.includes('\\') ||
      value.includes('%')
    ) {
      return false;
    }

    return value
      .split('/')
      .every((segment) => segment !== '.' && segment !== '..');
  }

  private isSafePathPrefix(value: string): boolean {
    return (
      value.startsWith('/') &&
      value.length <= 512 &&
      !value.includes('?') &&
      !value.includes('#') &&
      !value.includes('\\') &&
      !value.includes('%') &&
      value.split('/').every((segment) => segment !== '.' && segment !== '..')
    );
  }

  private hasConfiguration(value: unknown): boolean {
    return this.isRecord(value) && Object.keys(value).length > 0;
  }

  private isRecord(value: unknown): value is Record<string, unknown> {
    return (
      typeof value === 'object' &&
      value !== null &&
      !Array.isArray(value) &&
      (Object.getPrototypeOf(value) === Object.prototype ||
        Object.getPrototypeOf(value) === null)
    );
  }
}
