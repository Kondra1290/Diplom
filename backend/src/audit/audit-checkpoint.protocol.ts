export const AUDIT_CHECKPOINT_PROTOCOL_VERSION = 2 as const;

export interface AuditCheckpointPayloadV2 {
  checkpointVersion: typeof AUDIT_CHECKPOINT_PROTOCOL_VERSION;
  systemId: string;
  environmentId: string;
  chainId: string;
  lastEventId: string;
  lastHash: string;
  hashSchemaVersion: number;
  timestamp: string;
}

export interface SignedAuditCheckpoint {
  payload: AuditCheckpointPayloadV2;
  signature: string;
  keyVersion: number;
}

export function canonicalizeAuditCheckpoint(
  payload: AuditCheckpointPayloadV2,
): Buffer {
  return Buffer.from(
    JSON.stringify({
      checkpointVersion: payload.checkpointVersion,
      systemId: payload.systemId,
      environmentId: payload.environmentId,
      chainId: payload.chainId,
      lastEventId: payload.lastEventId,
      lastHash: payload.lastHash,
      hashSchemaVersion: payload.hashSchemaVersion,
      timestamp: payload.timestamp,
    }),
    'utf8',
  );
}
