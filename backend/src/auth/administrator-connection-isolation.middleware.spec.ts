import { requiresAdministratorConnectionIsolation } from './administrator-connection-isolation.middleware';

describe('administrator connection isolation', () => {
  it.each([
    '/ldap/admin-console',
    '/ldap/admin-presence',
    '/ldap/me',
    '/admin/users',
    '/audit',
  ])('isolates admin1 requests to %s', (path) => {
    expect(
      requiresAdministratorConnectionIsolation(path, 'admin1', 'admin1'),
    ).toBe(true);
  });

  it('does not isolate another certificate identity', () => {
    expect(
      requiresAdministratorConnectionIsolation('/admin/users', 'ivanov'),
    ).toBe(false);
  });

  it('does not isolate static assets', () => {
    expect(
      requiresAdministratorConnectionIsolation(
        '/assets/application.js',
        'admin1',
      ),
    ).toBe(false);
  });
});
