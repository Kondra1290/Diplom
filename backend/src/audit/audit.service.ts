import {
  Injectable,
  OnModuleInit,
  ServiceUnavailableException,
} from '@nestjs/common';
import {
  DataSource,
  EntityManager,
  EntityTarget,
  FindOptionsWhere,
  Between,
  LessThanOrEqual,
  MoreThanOrEqual,
  ObjectLiteral,
  Repository,
} from 'typeorm';

import { AuditLog } from './audit-log.entity';
import { NotificationOutbox, SecurityAlert } from './security-alert.entity';
import { ConfigService } from '@nestjs/config';
import { AuditQueryDto } from './dto/audit-query.dto';
import {
  AuditAction,
  AuditEventType,
  AuditObjectType,
  AuditResult,
  AuditSeverityLevel,
  AuditSource,
} from './audit-reference.entities';

export type AuditEventTypeCode =
  | 'USER_LOGIN_SUCCEEDED'
  | 'USER_LOGIN_FAILED'
  | 'AUTHORIZATION_DENIED'
  | 'ACCESS_REQUEST_CREATED'
  | 'LDAP_IDENTITY_RESOLVED'
  | 'LDAP_IDENTITY_FAILED'
  | 'OPA_ALLOW'
  | 'OPA_DENY'
  | 'OPA_ERROR'
  | 'VAULT_READ_SUCCESS'
  | 'VAULT_READ_FAILED'
  | 'TARGET_AUTH_STARTED'
  | 'TARGET_AUTH_SUCCESS'
  | 'TARGET_AUTH_FAILED'
  | 'SESSION_OPENED'
  | 'SESSION_CLOSED'
  | 'SESSION_EXPIRED'
  | 'CLIENT_CERTIFICATE_REVOKED'
  | 'CLIENT_CERTIFICATE_SUSPENDED'
  | 'CLIENT_CERTIFICATE_RESTORED'
  | 'CLIENT_CERTIFICATE_ISSUED'
  | 'CLIENT_CERTIFICATE_ACTION_REQUESTED'
  | 'CLIENT_CERTIFICATE_ACTION_CANCELLED'
  | 'CLIENT_CERTIFICATE_ACTION_APPROVED'
  | 'CLIENT_CERTIFICATE_ACTION_REJECTED'
  | 'RESOURCE_CREATED'
  | 'RESOURCE_UPDATED'
  | 'RESOURCE_DISABLED_ACCESS_DENIED'
  | 'LDAP_USER_CREATE_REQUESTED'
  | 'LDAP_USER_CREATED'
  | 'LDAP_USER_CREATE_FAILED'
  | 'LDAP_USER_DELETE_REQUESTED'
  | 'LDAP_USER_DELETED'
  | 'LDAP_USER_DELETE_FAILED'
  | 'LDAP_USER_ACCESS_UPDATED'
  | 'LDAP_USER_RESOURCE_ACCESS_GRANTED'
  | 'LDAP_USER_RESOURCE_ACCESS_REVOKED'
  | 'LDAP_USER_SESSIONS_TERMINATED'
  | 'ACCESS_REQUEST_RECOVERED'
  | 'CREDENTIAL_ROTATION_STARTED'
  | 'CREDENTIAL_ROTATION_SUCCEEDED'
  | 'CREDENTIAL_ROTATION_FAILED'
  | 'CREDENTIAL_ROTATION_RECOVERED'
  | 'CREDENTIAL_DEPENDENCY_UPDATED'
  | 'CREDENTIAL_DEPENDENCY_UPDATE_FAILED'
  | 'TARGET_RESOURCE_READ'
  | 'TARGET_RESOURCE_CHANGED'
  | 'ACCESS_APPROVAL_REQUESTED'
  | 'ACCESS_APPROVAL_APPROVED'
  | 'ACCESS_APPROVAL_REJECTED'
  | 'ACCESS_APPROVAL_RESERVED'
  | 'ACCESS_APPROVAL_RELEASED'
  | 'ACCESS_APPROVAL_CONSUMED'
  | 'ACCESS_APPROVAL_EXPIRED'
  | 'MANAGED_ACCOUNT_LIFECYCLE_UPDATED'
  | 'MANAGED_ACCOUNT_VERIFIED'
  | 'MANAGED_ACCOUNT_OUT_OF_SYNC'
  | 'RESOURCE_APPROVAL_POLICY_REQUESTED'
  | 'RESOURCE_APPROVAL_POLICY_APPROVED'
  | 'RESOURCE_APPROVAL_POLICY_REJECTED'
  | 'RESOURCE_APPROVAL_POLICY_CANCELLED'
  | 'TOKEN_ENROLLMENT_REQUESTED'
  | 'TOKEN_ENROLLMENT_APPROVED'
  | 'TOKEN_ENROLLMENT_REJECTED'
  | 'TOKEN_ENROLLMENT_TICKET_ISSUED'
  | 'TOKEN_ENROLLMENT_SCRIPT_STARTED'
  | 'TOKEN_ENROLLMENT_SCRIPT_FAILED'
  | 'TOKEN_ENROLLMENT_CSR_ACCEPTED'
  | 'TOKEN_ENROLLMENT_PROOF_VERIFIED'
  | 'TOKEN_ENROLLMENT_FAILED'
  | 'TOKEN_ENROLLMENT_CANCELLED'
  | 'TOKEN_ENROLLMENT_ACTIVATION_EXPIRED'
  | 'HARDWARE_TOKEN_FIRST_USE_ACTIVATED'
  | 'HARDWARE_TOKEN_CERTIFICATE_SETUP_COMPLETED'
  | 'HARDWARE_TOKEN_SUSPENDED'
  | 'HARDWARE_TOKEN_RESTORED'
  | 'HARDWARE_TOKEN_ACTION_REQUESTED'
  | 'HARDWARE_TOKEN_ACTION_CANCELLED'
  | 'HARDWARE_TOKEN_ACTION_APPROVED'
  | 'HARDWARE_TOKEN_ACTION_REJECTED'
  | 'HARDWARE_TOKEN_REVOKED'
  | 'DEVICE_CERTIFICATE_ISSUED'
  | 'TRUSTED_DEVICE_PROOF_CHALLENGE_RENEWED'
  | 'TRUSTED_DEVICE_ACTIVATED'
  | 'TRUSTED_DEVICE_GRANT_ISSUED'
  | 'TRUSTED_DEVICE_AUTH_SUCCEEDED'
  | 'TRUSTED_DEVICE_AUTH_FAILED'
  | 'TRUSTED_DEVICE_ACCESS_DENIED'
  | 'HARDWARE_TOKEN_PRESENCE_CONFIRMED'
  | 'HARDWARE_TOKEN_PRESENCE_EXPIRED'
  | 'TRUSTED_DEVICE_ENROLLMENT_TICKET_ISSUED'
  | 'TRUSTED_DEVICE_ENROLLMENT_REQUESTED'
  | 'TRUSTED_DEVICE_ENROLLMENT_REQUEST_CANCELLED'
  | 'TRUSTED_DEVICE_ENROLLMENT_REQUEST_APPROVED'
  | 'TRUSTED_DEVICE_ENROLLMENT_REQUEST_REJECTED'
  | 'TRUSTED_DEVICE_ENROLLMENT_PACKAGE_ISSUED'
  | 'TRUSTED_DEVICE_ENROLLMENT_COMPLETED'
  | 'TRUSTED_DEVICE_ENROLLMENT_FAILED'
  | 'TRUSTED_DEVICE_DELETION_REQUESTED'
  | 'TRUSTED_DEVICE_DELETION_CANCELLED'
  | 'TRUSTED_DEVICE_DELETION_APPROVED'
  | 'TRUSTED_DEVICE_DELETION_REJECTED'
  | 'SOFTWARE_CERTIFICATE_ENROLLMENT_CREATED'
  | 'SOFTWARE_CERTIFICATE_ENROLLMENT_APPROVED'
  | 'SOFTWARE_CERTIFICATE_ENROLLMENT_REJECTED'
  | 'SOFTWARE_CERTIFICATE_ENROLLMENT_CANCELLED'
  | 'SOFTWARE_CERTIFICATE_INSTALLER_ISSUED'
  | 'SOFTWARE_CERTIFICATE_ENROLLMENT_CLAIMED'
  | 'SOFTWARE_CERTIFICATE_ENROLLMENT_ISSUED'
  | 'SOFTWARE_CERTIFICATE_ENROLLMENT_COMPLETED'
  | 'SOFTWARE_CERTIFICATE_ENROLLMENT_FAILED';

export type AuditResultCode = 'SUCCESS' | 'ALLOW' | 'DENY' | 'ERROR';
export type AuditSeverityCode = 'INFO' | 'WARN' | 'ERROR';
export type AuditActionCode =
  | 'authenticate_user'
  | 'request_access'
  | 'resolve_identity'
  | 'check_access'
  | 'read_secret'
  | 'authenticate_target'
  | 'open_session'
  | 'close_session'
  | 'revoke_certificate'
  | 'suspend_certificate'
  | 'restore_certificate'
  | 'issue_certificate'
  | 'create_resource'
  | 'update_resource'
  | 'create_ldap_user'
  | 'delete_ldap_user'
  | 'update_ldap_user_access'
  | 'recover_request'
  | 'rotate_credential'
  | 'use_resource_session'
  | 'approve_access'
  | 'update_managed_account_lifecycle'
  | 'verify_managed_account'
  | 'enroll_station'
  | 'enroll_hardware_token'
  | 'manage_hardware_token'
  | 'manage_trusted_device'
  | 'authenticate_device'
  | 'verify_hardware_token_presence';

export type AuditObjectTypeCode =
  | 'SECRET_RESOURCE'
  | 'CLIENT_CERTIFICATE'
  | 'LDAP_USER'
  | 'TARGET_RESOURCE'
  | 'ENROLLMENT_STATION'
  | 'HARDWARE_TOKEN'
  | 'TOKEN_ENROLLMENT'
  | 'TRUSTED_DEVICE';

export interface AuditEventInput {
  correlationId: string;
  sessionId?: string;
  eventTypeCode: AuditEventTypeCode;
  resultCode: AuditResultCode;
  severityCode: AuditSeverityCode;
  actionCode: AuditActionCode;
  objectTypeCode?: AuditObjectTypeCode;
  actorUsername: string;
  actorRole?: string;
  actorGroups?: string[];
  objectName?: string;
  ipAddress?: string;
  message?: string;
  targetOperation?: string;
  targetStatus?: number;
  durationMs?: number;
  rowsAffected?: number;
}

interface ReferenceMaps {
  eventTypes: Map<string, AuditEventType>;
  sources: Map<string, AuditSource>;
  results: Map<string, AuditResult>;
  severities: Map<string, AuditSeverityLevel>;
  actions: Map<string, AuditAction>;
  objectTypes: Map<string, AuditObjectType>;
}

export interface AuditLogSummary {
  id: string;
  createdAt: Date;
  correlationId: string;
  sessionId: string | null;
  eventType: string;
  result: string;
  severity: string;
  action: string;
  actorUsername: string;
  actorRole: string | null;
  actorGroups: string[];
  objectName: string | null;
  ipAddress: string | null;
  message: string | null;
  targetOperation: string | null;
  targetStatus: number | null;
  durationMs: number | null;
  rowsAffected: number | null;
}

const EVENT_TYPES: Record<AuditEventTypeCode, string> = {
  USER_LOGIN_SUCCEEDED: 'Пользователь успешно вошёл в систему',
  USER_LOGIN_FAILED: 'Неуспешная попытка входа в систему',
  AUTHORIZATION_DENIED: 'Запрос отклонён из-за недостаточных полномочий',
  ACCESS_REQUEST_CREATED: 'Создан запрос доступа',
  LDAP_IDENTITY_RESOLVED: 'Пользователь найден в LDAP',
  LDAP_IDENTITY_FAILED: 'Ошибка определения пользователя в LDAP',
  OPA_ALLOW: 'OPA разрешил доступ',
  OPA_DENY: 'OPA запретил доступ',
  OPA_ERROR: 'Ошибка обращения к OPA',
  VAULT_READ_SUCCESS: 'Секрет прочитан из Vault',
  VAULT_READ_FAILED: 'Ошибка чтения секрета из Vault',
  TARGET_AUTH_STARTED: 'Начата аутентификация в целевом ресурсе',
  TARGET_AUTH_SUCCESS: 'Аутентификация в целевом ресурсе выполнена',
  TARGET_AUTH_FAILED: 'Ошибка аутентификации в целевом ресурсе',
  SESSION_OPENED: 'Сессия доступа открыта',
  SESSION_CLOSED: 'Сессия доступа закрыта',
  SESSION_EXPIRED: 'Истёк срок сессии доступа',
  CLIENT_CERTIFICATE_REVOKED: 'Клиентский сертификат отозван',
  CLIENT_CERTIFICATE_SUSPENDED:
    'Действие клиентского сертификата приостановлено',
  CLIENT_CERTIFICATE_RESTORED: 'Клиентский сертификат восстановлен',
  CLIENT_CERTIFICATE_ISSUED: 'Клиентский сертификат выпущен',
  CLIENT_CERTIFICATE_ACTION_REQUESTED:
    'Запрошено изменение состояния клиентского сертификата',
  CLIENT_CERTIFICATE_ACTION_CANCELLED:
    'Заявка изменения состояния клиентского сертификата отменена',
  CLIENT_CERTIFICATE_ACTION_APPROVED:
    'Изменение состояния клиентского сертификата согласовано',
  CLIENT_CERTIFICATE_ACTION_REJECTED:
    'Изменение состояния клиентского сертификата отклонено',
  RESOURCE_CREATED: 'Ресурс добавлен в каталог',
  RESOURCE_UPDATED: 'Ресурс изменён',
  RESOURCE_DISABLED_ACCESS_DENIED: 'Доступ к отключённому ресурсу заблокирован',
  LDAP_USER_CREATE_REQUESTED: 'Запрошено создание пользователя LDAP',
  LDAP_USER_CREATED: 'Пользователь LDAP создан',
  LDAP_USER_CREATE_FAILED: 'Ошибка создания пользователя LDAP',
  LDAP_USER_DELETE_REQUESTED: 'Запрошено удаление пользователя LDAP',
  LDAP_USER_DELETED: 'Пользователь LDAP удалён',
  LDAP_USER_DELETE_FAILED: 'Ошибка удаления пользователя LDAP',
  LDAP_USER_ACCESS_UPDATED: 'Права доступа пользователя LDAP изменены',
  LDAP_USER_RESOURCE_ACCESS_GRANTED: 'Пользователю назначен доступ к ресурсу',
  LDAP_USER_RESOURCE_ACCESS_REVOKED: 'У пользователя отозван доступ к ресурсу',
  LDAP_USER_SESSIONS_TERMINATED:
    'Активные сессии пользователя завершены администратором',
  ACCESS_REQUEST_RECOVERED: 'Зависший запрос доступа завершён',
  CREDENTIAL_ROTATION_STARTED: 'Начата ротация учётных данных',
  CREDENTIAL_ROTATION_SUCCEEDED: 'Ротация учётных данных завершена',
  CREDENTIAL_ROTATION_FAILED: 'Ошибка ротации учётных данных',
  CREDENTIAL_ROTATION_RECOVERED: 'Сбой ротации автоматически восстановлен',
  CREDENTIAL_DEPENDENCY_UPDATED: 'Зависимая конфигурация обновлена',
  CREDENTIAL_DEPENDENCY_UPDATE_FAILED:
    'Ошибка обновления зависимой конфигурации',
  TARGET_RESOURCE_READ: 'Чтение данных целевого ресурса',
  TARGET_RESOURCE_CHANGED: 'Изменение данных целевого ресурса',
  ACCESS_APPROVAL_REQUESTED: 'Запрошено согласование доступа',
  ACCESS_APPROVAL_APPROVED: 'Доступ согласован',
  ACCESS_APPROVAL_REJECTED: 'Согласование доступа отклонено',
  ACCESS_APPROVAL_RESERVED: 'Согласование зарезервировано для создания сессии',
  ACCESS_APPROVAL_RELEASED: 'Резерв согласования освобождён',
  ACCESS_APPROVAL_CONSUMED: 'Согласование использовано',
  ACCESS_APPROVAL_EXPIRED: 'Срок согласования истёк',
  MANAGED_ACCOUNT_LIFECYCLE_UPDATED:
    'Обновлён жизненный цикл управляемой учётной записи',
  MANAGED_ACCOUNT_VERIFIED: 'Управляемая учётная запись проверена',
  MANAGED_ACCOUNT_OUT_OF_SYNC: 'Управляемая учётная запись рассинхронизирована',
  RESOURCE_APPROVAL_POLICY_REQUESTED:
    'Запрошено изменение политики согласования ресурса',
  RESOURCE_APPROVAL_POLICY_APPROVED:
    'Изменение политики согласования ресурса одобрено',
  RESOURCE_APPROVAL_POLICY_REJECTED:
    'Изменение политики согласования ресурса отклонено',
  RESOURCE_APPROVAL_POLICY_CANCELLED:
    'Заявка изменения политики согласования ресурса отозвана',
  TOKEN_ENROLLMENT_REQUESTED: 'Запрошена регистрация аппаратного токена',
  TOKEN_ENROLLMENT_APPROVED: 'Регистрация аппаратного токена согласована',
  TOKEN_ENROLLMENT_REJECTED: 'Регистрация аппаратного токена отклонена',
  TOKEN_ENROLLMENT_TICKET_ISSUED:
    'Выдан одноразовый билет службы регистрации аппаратных токенов',
  TOKEN_ENROLLMENT_SCRIPT_STARTED:
    'Запущен одноразовый скрипт регистрации аппаратного токена',
  TOKEN_ENROLLMENT_SCRIPT_FAILED:
    'Одноразовый скрипт регистрации завершился ошибкой',
  TOKEN_ENROLLMENT_CSR_ACCEPTED: 'CSR аппаратного токена принят',
  TOKEN_ENROLLMENT_PROOF_VERIFIED:
    'Владение закрытым ключом аппаратного токена подтверждено',
  TOKEN_ENROLLMENT_FAILED: 'Регистрация аппаратного токена завершилась ошибкой',
  TOKEN_ENROLLMENT_CANCELLED: 'Регистрация аппаратного токена отменена',
  TOKEN_ENROLLMENT_ACTIVATION_EXPIRED:
    'Истёк срок первого входа с аппаратным токеном',
  HARDWARE_TOKEN_FIRST_USE_ACTIVATED:
    'Аппаратный токен активирован при первом входе',
  HARDWARE_TOKEN_CERTIFICATE_SETUP_COMPLETED:
    'Публичный сертификат аппаратного токена установлен на рабочем месте',
  HARDWARE_TOKEN_SUSPENDED: 'Аппаратный токен приостановлен',
  HARDWARE_TOKEN_RESTORED: 'Аппаратный токен восстановлен',
  HARDWARE_TOKEN_ACTION_REQUESTED:
    'Запрошено изменение состояния аппаратного токена',
  HARDWARE_TOKEN_ACTION_CANCELLED:
    'Заявка изменения состояния аппаратного токена отменена',
  HARDWARE_TOKEN_ACTION_APPROVED:
    'Изменение состояния аппаратного токена согласовано',
  HARDWARE_TOKEN_ACTION_REJECTED:
    'Изменение состояния аппаратного токена отклонено',
  HARDWARE_TOKEN_REVOKED: 'Аппаратный токен отозван',
  DEVICE_CERTIFICATE_ISSUED: 'Выпущен сертификат доверенного устройства',
  TRUSTED_DEVICE_PROOF_CHALLENGE_RENEWED:
    'Обновлена проверка владения ключом доверенного устройства',
  TRUSTED_DEVICE_ACTIVATED: 'Доверенное устройство активировано',
  TRUSTED_DEVICE_GRANT_ISSUED:
    'Доверенному устройству выдан одноразовый mTLS grant',
  TRUSTED_DEVICE_AUTH_SUCCEEDED:
    'Проверка доверенного рабочего места выполнена',
  TRUSTED_DEVICE_AUTH_FAILED: 'Ошибка проверки доверенного рабочего места',
  TRUSTED_DEVICE_ACCESS_DENIED:
    'Доступ с неподтверждённого рабочего места запрещён',
  HARDWARE_TOKEN_PRESENCE_CONFIRMED:
    'Присутствие аппаратного токена подтверждено',
  HARDWARE_TOKEN_PRESENCE_EXPIRED:
    'Сессия закрыта после извлечения аппаратного токена',
  TRUSTED_DEVICE_ENROLLMENT_TICKET_ISSUED:
    'Выдан билет регистрации доверенного рабочего места',
  TRUSTED_DEVICE_ENROLLMENT_REQUESTED:
    'Запрошено добавление доверенного рабочего места',
  TRUSTED_DEVICE_ENROLLMENT_REQUEST_CANCELLED:
    'Заявка добавления доверенного рабочего места отменена',
  TRUSTED_DEVICE_ENROLLMENT_REQUEST_APPROVED:
    'Добавление доверенного рабочего места согласовано',
  TRUSTED_DEVICE_ENROLLMENT_REQUEST_REJECTED:
    'Добавление доверенного рабочего места отклонено',
  TRUSTED_DEVICE_ENROLLMENT_PACKAGE_ISSUED:
    'Выдан автономный пакет регистрации доверенного рабочего места',
  TRUSTED_DEVICE_ENROLLMENT_COMPLETED:
    'Автоматическая регистрация доверенного рабочего места завершена',
  TRUSTED_DEVICE_ENROLLMENT_FAILED:
    'Автоматическая регистрация доверенного рабочего места завершилась ошибкой',
  TRUSTED_DEVICE_DELETION_REQUESTED:
    'Запрошено удаление доверенного рабочего места',
  TRUSTED_DEVICE_DELETION_CANCELLED:
    'Заявка удаления доверенного рабочего места отменена',
  TRUSTED_DEVICE_DELETION_APPROVED:
    'Удаление доверенного рабочего места согласовано',
  TRUSTED_DEVICE_DELETION_REJECTED:
    'Удаление доверенного рабочего места отклонено',
  SOFTWARE_CERTIFICATE_ENROLLMENT_CREATED:
    'Создана заявка на выпуск программного сертификата',
  SOFTWARE_CERTIFICATE_ENROLLMENT_APPROVED:
    'Выпуск программного сертификата согласован',
  SOFTWARE_CERTIFICATE_ENROLLMENT_REJECTED:
    'Выпуск программного сертификата отклонён',
  SOFTWARE_CERTIFICATE_ENROLLMENT_CANCELLED:
    'Заявка на выпуск программного сертификата отменена',
  SOFTWARE_CERTIFICATE_INSTALLER_ISSUED:
    'Выдан одноразовый установщик программного сертификата',
  SOFTWARE_CERTIFICATE_ENROLLMENT_CLAIMED:
    'Начата установка сертифика на рабочем месте',
  SOFTWARE_CERTIFICATE_ENROLLMENT_ISSUED:
    'Выпущен сертификат для рабочего места',
  SOFTWARE_CERTIFICATE_ENROLLMENT_COMPLETED:
    'Завершена установка сертифика на рабочем месте',
  SOFTWARE_CERTIFICATE_ENROLLMENT_FAILED:
    'Ошибка установки сертификата на рабочем месте',
};

const RESULTS: Record<AuditResultCode, string> = {
  SUCCESS: 'Успешно',
  ALLOW: 'Разрешено',
  DENY: 'Запрещено',
  ERROR: 'Ошибка',
};

const SEVERITIES: Record<AuditSeverityCode, string> = {
  INFO: 'Информация',
  WARN: 'Предупреждение',
  ERROR: 'Ошибка',
};

const ACTIONS: Record<AuditActionCode, string> = {
  authenticate_user: 'Вход пользователя в систему',
  request_access: 'Запрос доступа',
  resolve_identity: 'Определение пользователя',
  check_access: 'Проверка доступа',
  read_secret: 'Чтение секрета',
  authenticate_target: 'Аутентификация в целевом ресурсе',
  open_session: 'Открытие сессии',
  close_session: 'Закрытие сессии',
  revoke_certificate: 'Отзыв клиентского сертификата',
  suspend_certificate: 'Приостановка клиентского сертификата',
  restore_certificate: 'Восстановление клиентского сертификата',
  issue_certificate: 'Выпуск клиентского сертификата',
  create_resource: 'Создание ресурса',
  update_resource: 'Изменение ресурса',
  create_ldap_user: 'Создание пользователя LDAP',
  delete_ldap_user: 'Удаление пользователя LDAP',
  update_ldap_user_access: 'Изменение прав доступа пользователя LDAP',
  recover_request: 'Восстановление состояния запроса',
  rotate_credential: 'Ротация учётных данных ресурса',
  use_resource_session: 'Работа внутри целевого ресурса',
  approve_access: 'Согласование доступа',
  update_managed_account_lifecycle:
    'Настройка жизненного цикла управляемой учётной записи',
  verify_managed_account: 'Проверка управляемой учётной записи',
  enroll_station: 'Регистрация Enrollment Station',
  enroll_hardware_token: 'Регистрация аппаратного токена',
  manage_hardware_token: 'Управление аппаратным токеном',
  manage_trusted_device: 'Управление доверенным устройством',
  authenticate_device: 'Проверка доверенного рабочего места',
  verify_hardware_token_presence: 'Проверка присутствия аппаратного токена',
};

@Injectable()
export class AuditService implements OnModuleInit {
  private references?: ReferenceMaps;

  constructor(
    private readonly dataSource: DataSource,
    private readonly configService: ConfigService,
  ) {}

  async onModuleInit(): Promise<void> {
    await this.seedReferences();
    this.references = await this.loadReferences();
  }

  async record(
    input: AuditEventInput,
    entityManager?: EntityManager,
  ): Promise<void> {
    const references = this.references;

    if (!references) {
      throw new ServiceUnavailableException('Журнал аудита недоступен');
    }

    const eventType = references.eventTypes.get(input.eventTypeCode);
    const source = references.sources.get('BACKEND');
    const result = references.results.get(input.resultCode);
    const severity = references.severities.get(input.severityCode);
    const action = references.actions.get(input.actionCode);
    const objectType = references.objectTypes.get(
      input.objectTypeCode ?? 'SECRET_RESOURCE',
    );

    if (
      !eventType ||
      !source ||
      !result ||
      !severity ||
      !action ||
      !objectType
    ) {
      throw new ServiceUnavailableException('Журнал аудита недоступен');
    }

    try {
      const repository = entityManager
        ? entityManager.getRepository(AuditLog)
        : this.dataSource.getRepository(AuditLog);

      const saved = await repository.save({
        correlationId: input.correlationId,
        sessionId: input.sessionId ?? null,
        eventType,
        source,
        result,
        severity,
        action,
        objectType,
        actorUsername: input.actorUsername,
        actorRole: input.actorRole ?? null,
        actorGroups: input.actorGroups?.join(',') ?? null,
        objectName: input.objectName ?? null,
        ipAddress: input.ipAddress ?? null,
        message: input.message ?? null,
        targetOperation: input.targetOperation ?? null,
        targetStatus: input.targetStatus ?? null,
        durationMs: input.durationMs ?? null,
        rowsAffected: input.rowsAffected ?? null,
      });

      if (this.requiresSecurityAlert(input)) {
        const manager = entityManager ?? this.dataSource.manager;
        const alerts = manager.getRepository(SecurityAlert);
        const alert = await alerts.save(
          alerts.create({
            correlationId: input.correlationId,
            auditLogId: saved.id,
            eventType: input.eventTypeCode,
            severity: input.severityCode,
            actorUsername: input.actorUsername,
            objectName: input.objectName ?? null,
            message: input.message ?? null,
            status: 'OPEN',
            acknowledgedAt: null,
            acknowledgedBy: null,
          }),
        );
        if (this.configService.get<string>('SECURITY_ALERT_WEBHOOK_URL')) {
          const outbox = manager.getRepository(NotificationOutbox);
          await outbox.save(
            outbox.create({
              alertId: alert.id,
              destination: 'WEBHOOK',
              status: 'PENDING',
              attemptCount: 0,
              nextAttemptAt: new Date(),
              deliveredAt: null,
              lastError: null,
            }),
          );
        }
      }
    } catch {
      throw new ServiceUnavailableException('Журнал аудита недоступен');
    }
  }

  private requiresSecurityAlert(input: AuditEventInput): boolean {
    return (
      input.severityCode === 'ERROR' ||
      input.eventTypeCode === 'CLIENT_CERTIFICATE_REVOKED' ||
      input.eventTypeCode === 'LDAP_USER_DELETED' ||
      input.eventTypeCode === 'MANAGED_ACCOUNT_OUT_OF_SYNC'
    );
  }

  async findRecent(
    query: AuditQueryDto | number,
    maximumLimit = 200,
  ): Promise<AuditLogSummary[]> {
    const normalizedQuery: AuditQueryDto =
      typeof query === 'number'
        ? Object.assign(new AuditQueryDto(), { limit: query })
        : query;
    const where: FindOptionsWhere<AuditLog> = {};

    if (normalizedQuery.actorUsername) {
      where.actorUsername = normalizedQuery.actorUsername;
    }

    if (normalizedQuery.eventType) {
      where.eventType = { code: normalizedQuery.eventType };
    }

    if (normalizedQuery.result) {
      where.result = { code: normalizedQuery.result };
    }

    const from = normalizedQuery.from
      ? new Date(normalizedQuery.from)
      : undefined;
    const to = normalizedQuery.to ? new Date(normalizedQuery.to) : undefined;

    if (from && to) {
      where.createdAt = Between(from, to);
    } else if (from) {
      where.createdAt = MoreThanOrEqual(from);
    } else if (to) {
      where.createdAt = LessThanOrEqual(to);
    }

    const logs = await this.dataSource.getRepository(AuditLog).find({
      where,
      order: { createdAt: 'DESC' },
      skip: normalizedQuery.offset,
      take: Math.min(normalizedQuery.limit, maximumLimit),
    });

    return logs.map((log) => this.toSummary(log));
  }

  private toSummary(log: AuditLog): AuditLogSummary {
    return {
      id: log.id,
      createdAt: log.createdAt,
      correlationId: log.correlationId,
      sessionId: log.sessionId,
      eventType: log.eventType.code,
      result: log.result.code,
      severity: log.severity.code,
      action: log.action.code,
      actorUsername: log.actorUsername,
      actorRole: log.actorRole,
      actorGroups: log.actorGroups
        ? log.actorGroups.split(',').filter(Boolean)
        : [],
      objectName: log.objectName,
      ipAddress: log.ipAddress,
      message: log.message,
      targetOperation: log.targetOperation,
      targetStatus: log.targetStatus,
      durationMs: log.durationMs,
      rowsAffected: log.rowsAffected,
    };
  }

  private async seedReferences(): Promise<void> {
    await this.upsertReferences(AuditEventType, EVENT_TYPES);
    await this.upsertReferences(AuditSource, {
      BACKEND: 'Backend API',
    });
    await this.upsertReferences(AuditResult, RESULTS);
    await this.upsertReferences(AuditSeverityLevel, SEVERITIES);
    await this.upsertReferences(AuditAction, ACTIONS);
    await this.upsertReferences(AuditObjectType, {
      SECRET_RESOURCE: 'Ресурс с секретом',
      CLIENT_CERTIFICATE: 'Клиентский сертификат',
      LDAP_USER: 'Пользователь LDAP',
      TARGET_RESOURCE: 'Целевой ресурс',
      ENROLLMENT_STATION: 'Доверенная Enrollment Station',
      HARDWARE_TOKEN: 'Аппаратный токен',
      TOKEN_ENROLLMENT: 'Заявка регистрации токена',
      TRUSTED_DEVICE: 'Доверенное устройство',
    });
  }

  private async upsertReferences<T extends ObjectLiteral>(
    entity: EntityTarget<T>,
    values: Record<string, string>,
  ): Promise<void> {
    const repository = this.dataSource.getRepository(entity);

    await repository.upsert(
      Object.entries(values).map(
        ([code, name]) => ({ code, name }) as unknown as T,
      ),
      ['code'],
    );
  }

  private async loadReferences(): Promise<ReferenceMaps> {
    return {
      eventTypes: await this.toMap(
        this.dataSource.getRepository(AuditEventType),
      ),
      sources: await this.toMap(this.dataSource.getRepository(AuditSource)),
      results: await this.toMap(this.dataSource.getRepository(AuditResult)),
      severities: await this.toMap(
        this.dataSource.getRepository(AuditSeverityLevel),
      ),
      actions: await this.toMap(this.dataSource.getRepository(AuditAction)),
      objectTypes: await this.toMap(
        this.dataSource.getRepository(AuditObjectType),
      ),
    };
  }

  private async toMap<T extends { code: string }>(
    repository: Repository<T>,
  ): Promise<Map<string, T>> {
    const rows = await repository.find();

    return new Map(rows.map((row) => [row.code, row]));
  }
}
