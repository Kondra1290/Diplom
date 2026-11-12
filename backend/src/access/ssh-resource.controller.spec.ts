import { SshResourceController } from './ssh-resource.controller';

describe('SshResourceController', () => {
  it('emits syntactically valid terminal JavaScript', () => {
    const controller = new SshResourceController({} as never, {} as never);
    const page = (
      controller as unknown as {
        createPage(sessionId: string, nonce: string): string;
      }
    ).createPage('59e66f5d-e101-4d35-b80f-3a5357f9bed3', 'test-nonce');
    const scripts = [
      ...page.matchAll(/<script(?: [^>]*)?>([\s\S]*?)<\/script>/g),
    ];
    const terminalScript = scripts.at(-1)?.[1];

    expect(terminalScript).toBeDefined();
    // eslint-disable-next-line @typescript-eslint/no-implied-eval
    expect(() => new Function(terminalScript!)).not.toThrow();
    expect(terminalScript).toContain("terminal.write('\\r\\n\\x1b[33m");
  });
});
