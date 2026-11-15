import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  CheckpointValidationError,
  canonicalizeCheckpoint,
  compareCheckpoints,
  verifyCheckpoint,
} from "./checkpoint-protocol.mjs";
import { FileCheckpointStore } from "./file-checkpoint-store.mjs";
import { assertAuthorizedClient } from "./server.mjs";

const identity = {
  systemId: "password-manager",
  environmentId: "diplom-demo",
  chainId: "071e96bf-542e-4b25-99b8-a8e9ca2c234e",
};

const firstKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const secondKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const keyring = {
  versions: new Map([
    [1, firstKey.publicKey.export({ type: "spki", format: "pem" })],
    [2, secondKey.publicKey.export({ type: "spki", format: "pem" })],
  ]),
};
const verificationOptions = {
  keyring,
  ...identity,
  maximumFutureSkewMs: 300_000,
  allowLegacyV1: false,
  now: () => new Date("2026-11-14T12:00:00.000Z"),
};

test("accepts hash-chain v3 and both retained Transit key versions", () => {
  for (const [keyVersion, privateKey] of [
    [1, firstKey.privateKey],
    [2, secondKey.privateKey],
  ]) {
    const signed = createSignedCheckpoint({
      eventId: String(keyVersion),
      keyVersion,
      privateKey,
    });
    const verified = verifyCheckpoint(signed, verificationOptions);
    assert.equal(verified.payload.hashSchemaVersion, 3);
    assert.equal(verified.keyVersion, keyVersion);
  }
});

test("rejects a signature whose embedded Transit version does not match", () => {
  const signed = createSignedCheckpoint({
    eventId: "10",
    keyVersion: 1,
    privateKey: firstKey.privateKey,
  });
  signed.keyVersion = 2;

  assert.throws(
    () => verifyCheckpoint(signed, verificationOptions),
    /key version does not match/,
  );
});

test("rejects an invalid signature and an unknown protocol version", () => {
  const invalidSignature = createSignedCheckpoint({
    eventId: "11",
    keyVersion: 1,
    privateKey: secondKey.privateKey,
  });
  assert.throws(
    () => verifyCheckpoint(invalidSignature, verificationOptions),
    /signature is invalid/,
  );

  const unknownProtocol = createSignedCheckpoint({
    eventId: "12",
    keyVersion: 1,
    privateKey: firstKey.privateKey,
  });
  unknownProtocol.payload.checkpointVersion = 99;
  assert.throws(
    () => verifyCheckpoint(unknownProtocol, verificationOptions),
    /protocol version is invalid/,
  );
});

test("treats a newly signed identical chain head as an idempotent duplicate", () => {
  const first = verifyCheckpoint(
    createSignedCheckpoint({
      eventId: "20",
      keyVersion: 1,
      privateKey: firstKey.privateKey,
      timestamp: "2026-11-14T11:55:00.000Z",
    }),
    verificationOptions,
  );
  const repeated = verifyCheckpoint(
    createSignedCheckpoint({
      eventId: "20",
      keyVersion: 2,
      privateKey: secondKey.privateKey,
      timestamp: "2026-11-14T11:56:00.000Z",
    }),
    verificationOptions,
  );

  assert.deepEqual(compareCheckpoints(first, repeated), { duplicate: true });
});

test("rejects rollback and a conflicting hash for an existing event", () => {
  const current = verifiedCheckpoint("30");
  const older = verifiedCheckpoint("29");
  const conflict = verifiedCheckpoint("30", "b".repeat(64));

  assert.throws(
    () => compareCheckpoints(current, older),
    (error) =>
      error instanceof CheckpointValidationError && error.statusCode === 409,
  );
  assert.throws(
    () => compareCheckpoints(current, conflict),
    /Conflicting checkpoint/,
  );
});

test("durably appends, validates after restart, and does not store duplicates", async () => {
  const directory = await mkdtemp(join(tmpdir(), "pam-audit-receiver-"));
  await chmod(directory, 0o700);
  const path = join(directory, "checkpoints.ndjson");

  try {
    const store = new FileCheckpointStore(
      path,
      verificationOptions,
      () => new Date("2026-11-14T12:00:00.000Z"),
    );
    await store.initialize();
    assert.deepEqual(await store.append(verifiedCheckpoint("40")), {
      stored: true,
      duplicate: false,
    });
    assert.deepEqual(await store.append(verifiedCheckpoint("40")), {
      stored: false,
      duplicate: true,
    });
    await store.close();

    const restarted = new FileCheckpointStore(path, verificationOptions);
    await restarted.initialize();
    assert.equal(restarted.status().recordCount, 1);
    assert.equal(restarted.status().lastEventId, "40");
    await restarted.close();

    const lines = (await readFile(path, "utf8")).trim().split(/\r?\n/);
    assert.equal(lines.length, 1);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("serializes concurrent append attempts without corrupting the archive", async () => {
  const directory = await mkdtemp(join(tmpdir(), "pam-audit-receiver-"));
  await chmod(directory, 0o700);
  const path = join(directory, "checkpoints.ndjson");

  try {
    const store = new FileCheckpointStore(path, verificationOptions);
    await store.initialize();
    const first = store.append(verifiedCheckpoint("41"));
    const second = store.append(verifiedCheckpoint("42"));
    await Promise.all([first, second]);
    await store.close();

    const verifier = new FileCheckpointStore(path, verificationOptions);
    const status = await verifier.verify();
    assert.equal(status.recordCount, 2);
    assert.equal(status.lastEventId, "42");
    assert.equal(status.remoteSequence, 2);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("refuses to start with a damaged archive", async () => {
  const directory = await mkdtemp(join(tmpdir(), "pam-audit-receiver-"));
  await chmod(directory, 0o700);
  const path = join(directory, "checkpoints.ndjson");

  try {
    await writeFile(path, "{damaged}\n", { mode: 0o600 });
    const store = new FileCheckpointStore(path, verificationOptions);
    await assert.rejects(store.initialize(), /invalid JSON/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("refuses an archive whose final record was interrupted", async () => {
  const directory = await mkdtemp(join(tmpdir(), "pam-audit-receiver-"));
  await chmod(directory, 0o700);
  const path = join(directory, "checkpoints.ndjson");

  try {
    await writeFile(path, '{"incomplete":true}', { mode: 0o600 });
    const store = new FileCheckpointStore(path, verificationOptions);
    await assert.rejects(store.initialize(), /incomplete final line/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("requires the expected client URI SAN and ClientAuth EKU", () => {
  const socket = {
    authorized: true,
    getPeerCertificate: () => ({
      subjectaltname: "URI:urn:pam:backend:audit-checkpoint",
      ext_key_usage: ["1.3.6.1.5.5.7.3.2"],
      fingerprint256:
        "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA",
    }),
  };

  assert.doesNotThrow(() =>
    assertAuthorizedClient(
      socket,
      "urn:pam:backend:audit-checkpoint",
      "a".repeat(64),
    ),
  );
  assert.throws(
    () =>
      assertAuthorizedClient(
        socket,
        "urn:pam:backend:another-service",
        "a".repeat(64),
      ),
    /identity is not allowed/,
  );
});

test("rejects a checkpoint from another environment", () => {
  const signed = createSignedCheckpoint({
    eventId: "70",
    keyVersion: 1,
    privateKey: firstKey.privateKey,
  });
  signed.payload.environmentId = "production";

  assert.throws(
    () => verifyCheckpoint(signed, verificationOptions),
    /identity does not match/,
  );
});

test("checkpoint protocol contains no credential material", () => {
  const signed = createSignedCheckpoint({
    eventId: "80",
    keyVersion: 1,
    privateKey: firstKey.privateKey,
  });
  assert.deepEqual(Object.keys(signed.payload).sort(), [
    "chainId",
    "checkpointVersion",
    "environmentId",
    "hashSchemaVersion",
    "lastEventId",
    "lastHash",
    "systemId",
    "timestamp",
  ]);
});

function verifiedCheckpoint(eventId, hash = "a".repeat(64)) {
  return verifyCheckpoint(
    createSignedCheckpoint({
      eventId,
      hash,
      keyVersion: 1,
      privateKey: firstKey.privateKey,
    }),
    verificationOptions,
  );
}

function createSignedCheckpoint({
  eventId,
  hash = "a".repeat(64),
  keyVersion,
  privateKey,
  timestamp = "2026-11-14T11:59:00.000Z",
}) {
  const payload = {
    checkpointVersion: 2,
    ...identity,
    lastEventId: eventId,
    lastHash: hash,
    hashSchemaVersion: 3,
    timestamp,
  };
  const signature = sign("sha256", canonicalizeCheckpoint(payload), privateKey);
  return {
    payload,
    signature: `vault:v${keyVersion}:${signature.toString("base64")}`,
    keyVersion,
  };
}
