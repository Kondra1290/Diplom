export interface PolicyRequestContext {
  requested_at: string;
}

export function createPolicyRequestContext(
  now: Date = new Date(),
): PolicyRequestContext {
  return {
    requested_at: now.toISOString(),
  };
}
