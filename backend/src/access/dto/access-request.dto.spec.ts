import { validate } from 'class-validator';

import { AccessRequestDto } from './access-request.dto';

function createDto(justification: string): AccessRequestDto {
  return Object.assign(new AccessRequestDto(), {
    resource: 'grafana',
    action: 'open_session' as const,
    justification,
  });
}

describe('AccessRequestDto', () => {
  it('accepts a plain-text justification', async () => {
    await expect(
      validate(createDto('Доступ необходим для проверки отчёта за смену')),
    ).resolves.toEqual([]);
  });

  it.each<string>([
    '<scrIpt>alert(1);</scRipt>',
    '<img src=x onerror="window.__xss_test=1">',
    'Причина <b>срочно</b>',
  ])('rejects HTML-like markup in justification: %s', async (payload) => {
    const errors = await validate(createDto(payload));
    const justificationError = errors.find(
      (error) => error.property === 'justification',
    );

    expect(justificationError?.constraints?.matches).toBe(
      'Обоснование не должно содержать HTML-разметку',
    );
  });
});
