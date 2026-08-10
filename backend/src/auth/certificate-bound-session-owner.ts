import { UnauthorizedException } from '@nestjs/common';

import { normalizeCertificateSerialNumber } from './certificate-revocation.service';

export function createCertificateBoundSessionOwner(
  clientIdentity: string,
  certificateSerialNumber: string,
): string {
  const identity = clientIdentity.trim();
  const serialNumber = normalizeCertificateSerialNumber(
    certificateSerialNumber,
  );

  if (!identity || !serialNumber) {
    throw new UnauthorizedException(
      'Client certificate identity is incomplete',
    );
  }

  return `${identity.length}:${identity}:${serialNumber}`;
}
