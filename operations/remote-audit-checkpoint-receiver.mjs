import { appendFile, mkdir, readFile } from "node:fs/promises";
import { createServer } from "node:https";
import { dirname, resolve } from "node:path";
import { verify } from "node:crypto";

const required = (name) => {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
};

const host = process.env.AUDIT_RECEIVER_HOST?.trim() || "0.0.0.0";
const port = Number(process.env.AUDIT_RECEIVER_PORT || "9443");
const storagePath = resolve(
  process.env.AUDIT_RECEIVER_STORAGE_PATH || "./audit-checkpoints.ndjson",
);
const [key, cert, ca, publicKey] = await Promise.all([
  readFile(required("AUDIT_RECEIVER_TLS_KEY_PATH")),
  readFile(required("AUDIT_RECEIVER_TLS_CERT_PATH")),
  readFile(required("AUDIT_RECEIVER_CLIENT_CA_PATH")),
  readFile(required("AUDIT_CHECKPOINT_PUBLIC_KEY_PATH")),
]);

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error("AUDIT_RECEIVER_PORT must be a valid TCP port");
}

await mkdir(dirname(storagePath), { recursive: true });

let lastCheckpoint;

try {
  const existing = await readFile(storagePath, "utf8");
  const lines = existing.split(/\r?\n/).filter(Boolean);
  if (lines.length > 0) lastCheckpoint = JSON.parse(lines.at(-1));
} catch (error) {
  if (error?.code !== "ENOENT") throw error;
}

const sendJson = (response, status, body) => {
  const encoded = Buffer.from(JSON.stringify(body));
  response.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": encoded.length,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  response.end(encoded);
};

const parseBody = (request) =>
  new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    let length = 0;
    request.on("data", (chunk) => {
      length += chunk.length;
      if (length > 16 * 1024) {
        rejectBody(new Error("Checkpoint body is too large"));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => {
      try {
        resolveBody(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        rejectBody(new Error("Checkpoint body is not valid JSON"));
      }
    });
    request.on("error", rejectBody);
  });

const normalize = (body) => {
  const source = body?.payload;
  const checkpointVersion = Number(source?.checkpointVersion);
  const lastEventId = String(source?.lastEventId ?? "");
  const lastHash = String(source?.lastHash ?? "").toLowerCase();
  const hashSchemaVersion = Number(source?.hashSchemaVersion);
  const timestamp = String(source?.timestamp ?? "");
  const signature = String(body?.signature ?? "");
  const keyVersion = Number(body?.keyVersion);

  if (
    checkpointVersion !== 1 ||
    !/^[1-9][0-9]*$/.test(lastEventId) ||
    !/^[a-f0-9]{64}$/.test(lastHash) ||
    ![1, 2].includes(hashSchemaVersion) ||
    !Number.isInteger(keyVersion) ||
    keyVersion < 1 ||
    !/^vault:v[1-9][0-9]*:[A-Za-z0-9+/=]+$/.test(signature) ||
    !Number.isFinite(Date.parse(timestamp))
  ) {
    throw new Error("Checkpoint fields are invalid");
  }

  const payload = {
    checkpointVersion,
    lastEventId,
    lastHash,
    hashSchemaVersion,
    timestamp,
  };
  const signatureBytes = Buffer.from(signature.split(":", 3)[2], "base64");
  const valid = verify(
    "sha256",
    Buffer.from(JSON.stringify(payload), "utf8"),
    publicKey,
    signatureBytes,
  );

  if (!valid) throw new Error("Checkpoint signature is invalid");

  return { payload, signature, keyVersion };
};

let writeQueue = Promise.resolve();

const storeCheckpoint = async (checkpoint) => {
  const previous = lastCheckpoint?.payload;
  const currentEventId = BigInt(checkpoint.payload.lastEventId);

  if (previous) {
    const previousEventId = BigInt(previous.lastEventId);

    if (currentEventId < previousEventId) {
      throw new Error("Checkpoint sequence rollback was rejected");
    }

    if (currentEventId === previousEventId) {
      if (
        checkpoint.payload.lastHash === previous.lastHash &&
        checkpoint.signature === lastCheckpoint.signature
      ) {
        return { stored: false, duplicate: true };
      }

      throw new Error("Conflicting checkpoint for an existing event was rejected");
    }
  }

  const record = {
    ...checkpoint,
    receivedAt: new Date().toISOString(),
    remoteSequence: Number(lastCheckpoint?.remoteSequence ?? 0) + 1,
  };
  await appendFile(storagePath, `${JSON.stringify(record)}\n`, {
    encoding: "utf8",
    mode: 0o600,
    flag: "a",
  });
  lastCheckpoint = record;
  return { stored: true, duplicate: false };
};

const server = createServer(
  {
    key,
    cert,
    ca,
    requestCert: true,
    rejectUnauthorized: true,
    minVersion: "TLSv1.2",
  },
  async (request, response) => {
    if (request.method === "GET" && request.url === "/health") {
      sendJson(response, 200, {
        status: "ok",
        lastEventId: lastCheckpoint?.payload?.lastEventId ?? null,
      });
      return;
    }

    if (request.method !== "POST" || request.url !== "/v1/checkpoints") {
      sendJson(response, 404, { error: "not_found" });
      return;
    }

    try {
      const checkpoint = normalize(await parseBody(request));
      const operation = writeQueue.then(() => storeCheckpoint(checkpoint));
      writeQueue = operation.catch(() => undefined);
      const result = await operation;
      sendJson(response, result.stored ? 201 : 200, result);
    } catch (error) {
      sendJson(response, 400, {
        error: error instanceof Error ? error.message : "invalid_checkpoint",
      });
    }
  },
);

server.listen(port, host, () => {
  process.stdout.write(
    `Remote audit checkpoint receiver is listening on https://${host}:${port}\n`,
  );
});

const shutdown = () => server.close(() => process.exit(0));
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
