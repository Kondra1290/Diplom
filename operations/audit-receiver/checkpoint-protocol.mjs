import { verify } from "node:crypto";
import { readFile } from "node:fs/promises";

export class CheckpointValidationError extends Error {
  constructor(message, statusCode = 400) {
    super(message);
    this.name = "CheckpointValidationError";
    this.statusCode = statusCode;
  }
}

export async function loadCheckpointKeyring(path) {
  const source = JSON.parse(await readFile(path, "utf8"));
  const versions = new Map();

  for (const [version, publicKey] of Object.entries(source?.versions ?? {})) {
    const numericVersion = Number(version);
    if (
      !Number.isInteger(numericVersion) ||
      numericVersion < 1 ||
      typeof publicKey !== "string" ||
      !publicKey.includes("PUBLIC KEY")
    ) {
      throw new Error("Audit checkpoint public keyring is invalid");
    }
    versions.set(numericVersion, publicKey);
  }

  if (versions.size === 0) {
    throw new Error("Audit checkpoint public keyring is empty");
  }

  return {
    keyName: String(source.keyName ?? ""),
    latestVersion: Number(source.latestVersion),
    versions,
  };
}

export function canonicalizeCheckpoint(payload) {
  if (payload.checkpointVersion === 1) {
    return Buffer.from(
      JSON.stringify({
        checkpointVersion: 1,
        lastEventId: payload.lastEventId,
        lastHash: payload.lastHash,
        hashSchemaVersion: payload.hashSchemaVersion,
        timestamp: payload.timestamp,
      }),
      "utf8",
    );
  }

  return Buffer.from(
    JSON.stringify({
      checkpointVersion: 2,
      systemId: payload.systemId,
      environmentId: payload.environmentId,
      chainId: payload.chainId,
      lastEventId: payload.lastEventId,
      lastHash: payload.lastHash,
      hashSchemaVersion: payload.hashSchemaVersion,
      timestamp: payload.timestamp,
    }),
    "utf8",
  );
}

export function verifyCheckpoint(body, options) {
  const source = body?.payload;
  const checkpointVersion = Number(source?.checkpointVersion);
  const keyVersion = Number(body?.keyVersion);
  const signature = String(body?.signature ?? "");

  if (![1, 2].includes(checkpointVersion)) {
    throw new CheckpointValidationError(
      "Checkpoint protocol version is invalid",
    );
  }
  if (checkpointVersion === 1 && !options.allowLegacyV1) {
    throw new CheckpointValidationError(
      "Legacy checkpoint protocol is disabled",
    );
  }
  if (!Number.isInteger(keyVersion) || keyVersion < 1) {
    throw new CheckpointValidationError("Checkpoint key version is invalid");
  }

  const signatureMatch = /^vault:v([1-9][0-9]*):([A-Za-z0-9+/]+={0,2})$/.exec(
    signature,
  );
  if (!signatureMatch || Number(signatureMatch[1]) !== keyVersion) {
    throw new CheckpointValidationError(
      "Checkpoint signature key version does not match",
    );
  }

  const publicKey = options.keyring.versions.get(keyVersion);
  if (!publicKey) {
    throw new CheckpointValidationError(
      "Checkpoint signature uses an unknown key version",
    );
  }

  const payload = normalizePayload(source, checkpointVersion, options);
  const signatureBytes = Buffer.from(signatureMatch[2], "base64");
  const valid = verify(
    "sha256",
    canonicalizeCheckpoint(payload),
    publicKey,
    signatureBytes,
  );
  if (!valid) {
    throw new CheckpointValidationError("Checkpoint signature is invalid");
  }

  return { payload, signature, keyVersion };
}

export function compareCheckpoints(previous, current) {
  const previousEventId = BigInt(previous.payload.lastEventId);
  const currentEventId = BigInt(current.payload.lastEventId);

  if (currentEventId < previousEventId) {
    throw new CheckpointValidationError(
      "Checkpoint sequence rollback was rejected",
      409,
    );
  }

  if (currentEventId === previousEventId) {
    if (
      current.payload.lastHash === previous.payload.lastHash &&
      current.payload.hashSchemaVersion ===
        previous.payload.hashSchemaVersion &&
      checkpointIdentity(current.payload) ===
        checkpointIdentity(previous.payload)
    ) {
      return { duplicate: true };
    }
    throw new CheckpointValidationError(
      "Conflicting checkpoint for an existing event was rejected",
      409,
    );
  }

  return { duplicate: false };
}

function normalizePayload(source, checkpointVersion, options) {
  const lastEventId = String(source?.lastEventId ?? "");
  const lastHash = String(source?.lastHash ?? "").toLowerCase();
  const hashSchemaVersion = Number(source?.hashSchemaVersion);
  const timestamp = String(source?.timestamp ?? "");

  if (
    !/^[1-9][0-9]*$/.test(lastEventId) ||
    !/^[a-f0-9]{64}$/.test(lastHash) ||
    ![1, 2, 3].includes(hashSchemaVersion) ||
    !isCanonicalTimestamp(timestamp)
  ) {
    throw new CheckpointValidationError("Checkpoint payload is invalid");
  }

  if (
    new Date(timestamp).getTime() >
    options.now().getTime() + options.maximumFutureSkewMs
  ) {
    throw new CheckpointValidationError(
      "Checkpoint timestamp is in the future",
    );
  }

  if (checkpointVersion === 1) {
    return {
      checkpointVersion,
      lastEventId,
      lastHash,
      hashSchemaVersion,
      timestamp,
    };
  }

  const systemId = String(source?.systemId ?? "");
  const environmentId = String(source?.environmentId ?? "");
  const chainId = String(source?.chainId ?? "");
  if (
    systemId !== options.systemId ||
    environmentId !== options.environmentId ||
    chainId !== options.chainId
  ) {
    throw new CheckpointValidationError(
      "Checkpoint identity does not match this receiver",
    );
  }

  return {
    checkpointVersion,
    systemId,
    environmentId,
    chainId,
    lastEventId,
    lastHash,
    hashSchemaVersion,
    timestamp,
  };
}

function checkpointIdentity(payload) {
  if (payload.checkpointVersion === 1) return "legacy-v1";
  return `${payload.systemId}\u0000${payload.environmentId}\u0000${payload.chainId}`;
}

function isCanonicalTimestamp(value) {
  const parsed = new Date(value);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString() === value;
}
