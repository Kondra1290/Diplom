export interface PolicyRequestContext {
  ip_address: string;
  requested_at: string;
}

export function createPolicyRequestContext(
  ipAddress?: string,
  now: Date = new Date(),
): PolicyRequestContext {
  return {
    ip_address: normalizeClientIp(ipAddress),
    requested_at: now.toISOString(),
  };
}

export function normalizeClientIp(ipAddress?: string): string {
  const value = ipAddress?.trim().toLowerCase();

  if (!value) {
    return 'unknown';
  }

  if (value.startsWith('::ffff:')) {
    return value.slice('::ffff:'.length);
  }

  return value;
}
