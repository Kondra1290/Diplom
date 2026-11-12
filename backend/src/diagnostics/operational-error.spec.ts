import { classifyOperationalFailure } from './operational-error';

describe('classifyOperationalFailure', () => {
  it.each([
    ['ETIMEDOUT', 'RESOURCE_TIMEOUT'],
    ['ECONNREFUSED', 'RESOURCE_UNREACHABLE'],
    ['self signed certificate', 'RESOURCE_TLS_FAILED'],
    ['authentication failed', 'RESOURCE_AUTH_FAILED'],
    ['target is absent from allowlist', 'RESOURCE_CONFIGURATION_ERROR'],
  ])('maps %s to %s', (message, expectedCode) => {
    expect(classifyOperationalFailure(new Error(message)).code).toBe(
      expectedCode,
    );
  });

  it('does not expose an unknown connector error', () => {
    expect(
      classifyOperationalFailure(new Error('secret internal detail')),
    ).toEqual({
      code: 'CONNECTOR_FAILED',
      message: 'Коннектор ресурса завершил проверку с ошибкой',
      retryable: true,
    });
  });
});
