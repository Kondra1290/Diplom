import { UnauthorizedException } from '@nestjs/common';

import { createCertificateBoundSessionOwner } from './certificate-bound-session-owner';

describe('createCertificateBoundSessionOwner', () => {
  it('binds otherwise identical identities to distinct certificates', () => {
    const first = createCertificateBoundSessionOwner('petrov', 'AA:01');
    const second = createCertificateBoundSessionOwner('petrov', 'AA:02');

    expect(first).not.toBe(second);
  });

  it('normalizes certificate serial formatting', () => {
    expect(createCertificateBoundSessionOwner('petrov', 'aa:01')).toBe(
      createCertificateBoundSessionOwner('petrov', 'AA01'),
    );
  });

  it('rejects an incomplete certificate principal', () => {
    expect(() => createCertificateBoundSessionOwner('petrov', '')).toThrow(
      UnauthorizedException,
    );
  });
});
