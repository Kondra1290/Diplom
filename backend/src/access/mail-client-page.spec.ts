import { createMailClientPage } from './mail-client-page';

describe('createMailClientPage', () => {
  it('emits syntactically valid client JavaScript with working regex escapes', () => {
    const page = createMailClientPage(
      '59e66f5d-e101-4d35-b80f-3a5357f9bed3',
      'test-nonce',
    );
    const script = page.match(
      /<script nonce="test-nonce">([\s\S]*?)<\/script>/,
    )?.[1];

    expect(script).toBeDefined();
    // eslint-disable-next-line @typescript-eslint/no-implied-eval
    expect(() => new Function(script!)).not.toThrow();
    expect(script).toContain('split(/\\s+/)');
    expect(script).toContain('installCategoryPicker()');
  });
});
