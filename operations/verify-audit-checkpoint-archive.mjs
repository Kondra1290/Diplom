import { resolve } from "node:path";

import { loadCheckpointKeyring } from "./audit-receiver/checkpoint-protocol.mjs";
import { FileCheckpointStore } from "./audit-receiver/file-checkpoint-store.mjs";

const required = (name) => {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
};
const keyring = await loadCheckpointKeyring(
  required("AUDIT_CHECKPOINT_KEYRING_PATH"),
);
const storagePath = resolve(required("AUDIT_RECEIVER_STORAGE_PATH"));
const verificationOptions = {
  keyring,
  systemId: required("AUDIT_RECEIVER_SYSTEM_ID"),
  environmentId: required("AUDIT_RECEIVER_ENVIRONMENT_ID"),
  chainId: required("AUDIT_RECEIVER_CHAIN_ID"),
  maximumFutureSkewMs: Number.MAX_SAFE_INTEGER,
  allowLegacyV1:
    process.env.AUDIT_RECEIVER_ALLOW_LEGACY_V1?.trim().toLowerCase() ===
    "true",
  now: () => new Date(),
};

let status;
let lastError;
for (let attempt = 1; attempt <= 3; attempt += 1) {
  try {
    const store = new FileCheckpointStore(storagePath, verificationOptions);
    status = await store.verify();
    break;
  } catch (error) {
    lastError = error;
    if (attempt < 3) await delay(500);
  }
}
if (!status) throw lastError;
process.stdout.write(`${JSON.stringify({ verified: true, ...status })}\n`);

function delay(milliseconds) {
  return new Promise((resolveDelay) => setTimeout(resolveDelay, milliseconds));
}
