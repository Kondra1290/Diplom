const PAM_USER_URI_PREFIX = 'URI:urn:pam:user:';
const PAM_USERNAME_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export interface CertificateIdentityFields {
  subject?: unknown;
  subjectaltname?: string;
}

export function extractPamUserIdentityFromSubjectAltName(
  subjectAltName: string | undefined,
): string | undefined {
  const identities = (subjectAltName ?? '')
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.startsWith(PAM_USER_URI_PREFIX))
    .map((part) => part.slice(PAM_USER_URI_PREFIX.length).trim().toLowerCase());

  if (
    identities.length !== 1 ||
    !PAM_USERNAME_PATTERN.test(identities[0])
  ) {
    return undefined;
  }

  return identities[0];
}

export function extractClientCertificateIdentity(
  certificate: CertificateIdentityFields,
): string | undefined {
  return extractPamUserIdentityFromSubjectAltName(certificate.subjectaltname);
}
