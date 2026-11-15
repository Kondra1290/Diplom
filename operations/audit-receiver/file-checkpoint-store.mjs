import { constants, createReadStream } from "node:fs";
import { lstat, mkdir, open } from "node:fs/promises";
import { dirname } from "node:path";
import { createInterface } from "node:readline";

import {
  CheckpointValidationError,
  compareCheckpoints,
  verifyCheckpoint,
} from "./checkpoint-protocol.mjs";

export class FileCheckpointStore {
  constructor(storagePath, verificationOptions, now = () => new Date()) {
    this.storagePath = storagePath;
    this.verificationOptions = verificationOptions;
    this.now = now;
    this.handle = undefined;
    this.lastCheckpoint = undefined;
    this.recordCount = 0;
    this.writeQueue = Promise.resolve();
    this.closed = false;
  }

  async initialize() {
    const parent = dirname(this.storagePath);
    await mkdir(parent, { recursive: true, mode: 0o700 });
    await assertSafeDirectory(parent);

    let existed = true;
    try {
      await assertSafeFile(this.storagePath);
      await this.verifyExistingArchive();
    } catch (error) {
      if (error?.code !== "ENOENT") throw error;
      existed = false;
    }

    const flags =
      constants.O_APPEND |
      constants.O_CREAT |
      constants.O_WRONLY |
      (constants.O_NOFOLLOW ?? 0);
    this.handle = await open(this.storagePath, flags, 0o600);
    await assertSafeOpenFile(this.handle);

    if (!existed) {
      await this.handle.sync();
      await syncDirectory(parent);
    }

    return this.status();
  }

  async verify() {
    const parent = dirname(this.storagePath);
    await assertSafeDirectory(parent);
    await assertSafeFile(this.storagePath);
    await this.verifyExistingArchive();
    return this.status();
  }

  append(checkpoint) {
    if (this.closed || !this.handle) {
      return Promise.reject(new Error("Checkpoint store is closed"));
    }

    const operation = this.writeQueue.then(() =>
      this.appendInternal(checkpoint),
    );
    this.writeQueue = operation.catch(() => undefined);
    return operation;
  }

  status() {
    return {
      ready: Boolean(this.handle) && !this.closed,
      recordCount: this.recordCount,
      lastEventId: this.lastCheckpoint?.payload?.lastEventId ?? null,
      lastHash: this.lastCheckpoint?.payload?.lastHash ?? null,
      hashSchemaVersion:
        this.lastCheckpoint?.payload?.hashSchemaVersion ?? null,
      lastReceivedAt: this.lastCheckpoint?.receivedAt ?? null,
      remoteSequence: this.lastCheckpoint?.remoteSequence ?? 0,
    };
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    await this.writeQueue;
    if (this.handle) {
      await this.handle.sync();
      await this.handle.close();
      this.handle = undefined;
    }
  }

  async appendInternal(checkpoint) {
    if (this.lastCheckpoint) {
      const comparison = compareCheckpoints(this.lastCheckpoint, checkpoint);
      if (comparison.duplicate) {
        return { stored: false, duplicate: true };
      }
    }

    const record = {
      ...checkpoint,
      receivedAt: this.now().toISOString(),
      remoteSequence: (this.lastCheckpoint?.remoteSequence ?? 0) + 1,
    };
    await this.handle.writeFile(`${JSON.stringify(record)}\n`, "utf8");
    await this.handle.sync();
    this.lastCheckpoint = record;
    this.recordCount += 1;
    return { stored: true, duplicate: false };
  }

  async verifyExistingArchive() {
    const metadata = await lstat(this.storagePath);
    if (metadata.size === 0) return;

    const handle = await open(this.storagePath, "r");
    try {
      const finalByte = Buffer.alloc(1);
      await handle.read(finalByte, 0, 1, metadata.size - 1);
      if (finalByte[0] !== 0x0a) {
        throw new Error(
          "Audit checkpoint archive has an incomplete final line",
        );
      }
    } finally {
      await handle.close();
    }

    const lines = createInterface({
      input: createReadStream(this.storagePath, { encoding: "utf8" }),
      crlfDelay: Infinity,
    });
    let expectedSequence = 1;
    let previous;

    for await (const line of lines) {
      if (!line) {
        throw new Error("Audit checkpoint archive contains an empty line");
      }
      let record;
      try {
        record = JSON.parse(line);
      } catch {
        throw new Error("Audit checkpoint archive contains invalid JSON");
      }
      const checkpoint = verifyCheckpoint(record, this.verificationOptions);
      if (
        record.remoteSequence !== expectedSequence ||
        !isCanonicalTimestamp(record.receivedAt)
      ) {
        throw new Error("Audit checkpoint archive sequence is invalid");
      }
      if (previous) {
        const comparison = compareCheckpoints(previous, checkpoint);
        if (comparison.duplicate) {
          throw new CheckpointValidationError(
            "Audit checkpoint archive contains a duplicate",
          );
        }
      }
      previous = {
        ...checkpoint,
        receivedAt: record.receivedAt,
        remoteSequence: record.remoteSequence,
      };
      expectedSequence += 1;
    }

    this.lastCheckpoint = previous;
    this.recordCount = expectedSequence - 1;
  }
}

async function assertSafeDirectory(path) {
  const metadata = await lstat(path);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    throw new Error("Audit checkpoint storage directory is unsafe");
  }
  assertPrivateOwnership(metadata, "directory");
}

async function assertSafeFile(path) {
  const metadata = await lstat(path);
  if (!metadata.isFile() || metadata.isSymbolicLink()) {
    throw new Error("Audit checkpoint storage path is unsafe");
  }
  assertPrivateOwnership(metadata, "file");
}

async function assertSafeOpenFile(handle) {
  const metadata = await handle.stat();
  if (!metadata.isFile()) {
    throw new Error("Audit checkpoint storage handle is not a regular file");
  }
  assertPrivateOwnership(metadata, "file");
}

function assertPrivateOwnership(metadata, kind) {
  if (process.platform === "win32") return;
  if ((metadata.mode & 0o077) !== 0) {
    throw new Error(`Audit checkpoint ${kind} permissions are too broad`);
  }
  if (
    typeof process.geteuid === "function" &&
    metadata.uid !== process.geteuid()
  ) {
    throw new Error(`Audit checkpoint ${kind} owner is invalid`);
  }
}

async function syncDirectory(path) {
  if (process.platform === "win32") return;
  const handle = await open(path, "r");
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

function isCanonicalTimestamp(value) {
  if (typeof value !== "string") return false;
  const parsed = new Date(value);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString() === value;
}
