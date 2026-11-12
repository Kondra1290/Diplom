export type OperationalFailureCode =
  | 'PROJECT_DEPENDENCY_UNAVAILABLE'
  | 'RESOURCE_UNREACHABLE'
  | 'RESOURCE_TIMEOUT'
  | 'RESOURCE_TLS_FAILED'
  | 'RESOURCE_AUTH_FAILED'
  | 'CONNECTOR_FAILED'
  | 'RESOURCE_CONFIGURATION_ERROR';

export interface OperationalFailure {
  code: OperationalFailureCode;
  message: string;
  retryable: boolean;
}

export function classifyOperationalFailure(error: unknown): OperationalFailure {
  const message = error instanceof Error ? error.message : String(error);
  const code = readErrorCode(error).toUpperCase();
  const normalized = `${code} ${message}`.toLowerCase();

  if (
    normalized.includes('timeout') ||
    normalized.includes('timed out') ||
    normalized.includes('etimedout') ||
    normalized.includes('abort')
  ) {
    return {
      code: 'RESOURCE_TIMEOUT',
      message: 'Истекло время ожидания ответа целевого ресурса',
      retryable: true,
    };
  }
  if (
    normalized.includes('certificate') ||
    normalized.includes('tls') ||
    normalized.includes('ssl') ||
    normalized.includes('self signed') ||
    normalized.includes('unable_to_verify')
  ) {
    return {
      code: 'RESOURCE_TLS_FAILED',
      message: 'Не удалось установить доверенное TLS-соединение с ресурсом',
      retryable: false,
    };
  }
  if (
    normalized.includes('authentication') ||
    normalized.includes('credentials') ||
    normalized.includes('password') ||
    normalized.includes('unauthorized') ||
    normalized.includes('forbidden') ||
    normalized.includes('28p01')
  ) {
    return {
      code: 'RESOURCE_AUTH_FAILED',
      message: 'Ресурс доступен, но отклонил служебную аутентификацию',
      retryable: false,
    };
  }
  if (
    normalized.includes('econnrefused') ||
    normalized.includes('econnreset') ||
    normalized.includes('enotfound') ||
    normalized.includes('ehostunreach') ||
    normalized.includes('enetunreach') ||
    normalized.includes('connection closed') ||
    normalized.includes('could not establish')
  ) {
    return {
      code: 'RESOURCE_UNREACHABLE',
      message: 'Не удалось установить соединение с целевым ресурсом',
      retryable: true,
    };
  }
  if (
    normalized.includes('invalid') ||
    normalized.includes('malformed') ||
    normalized.includes('unsafe') ||
    normalized.includes('allowlist') ||
    normalized.includes('url')
  ) {
    return {
      code: 'RESOURCE_CONFIGURATION_ERROR',
      message: 'Конфигурация подключения к ресурсу некорректна',
      retryable: false,
    };
  }
  return {
    code: 'CONNECTOR_FAILED',
    message: 'Коннектор ресурса завершил проверку с ошибкой',
    retryable: true,
  };
}

function readErrorCode(error: unknown): string {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === 'string' ? code : '';
  }
  return '';
}
