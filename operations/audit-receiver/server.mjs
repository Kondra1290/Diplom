import { timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:https";
import { resolve } from "node:path";

import {
  CheckpointValidationError,
  loadCheckpointKeyring,
  verifyCheckpoint,
} from "./checkpoint-protocol.mjs";
import { FileCheckpointStore } from "./file-checkpoint-store.mjs";

export async function createAuditReceiver(environment = process.env) {
  const required = (name) => {
    const value = environment[name]?.trim();
    if (!value) throw new Error(`${name} is required`);
    return value;
  };
  const host = environment.AUDIT_RECEIVER_HOST?.trim() || "0.0.0.0";
  const port = readInteger(environment.AUDIT_RECEIVER_PORT, 9443, 1, 65_535);
  const maximumFutureSkewMs =
    readInteger(
      environment.AUDIT_RECEIVER_MAX_FUTURE_SKEW_SECONDS,
      300,
      0,
      3_600,
    ) * 1000;
  const storagePath = resolve(
    environment.AUDIT_RECEIVER_STORAGE_PATH || "./audit-checkpoints.ndjson",
  );
  const expectedClientUriSan = required(
    "AUDIT_RECEIVER_EXPECTED_CLIENT_URI_SAN",
  );
  const expectedClientFingerprint = normalizeFingerprint(
    environment.AUDIT_RECEIVER_EXPECTED_CLIENT_FINGERPRINT256,
  );
  const allowLegacyV1 =
    environment.AUDIT_RECEIVER_ALLOW_LEGACY_V1?.trim().toLowerCase() === "true";
  const [key, cert, ca, keyring] = await Promise.all([
    readFile(required("AUDIT_RECEIVER_TLS_KEY_PATH")),
    readFile(required("AUDIT_RECEIVER_TLS_CERT_PATH")),
    readFile(required("AUDIT_RECEIVER_CLIENT_CA_PATH")),
    loadCheckpointKeyring(required("AUDIT_CHECKPOINT_KEYRING_PATH")),
  ]);
  const verificationOptions = {
    keyring,
    systemId: required("AUDIT_RECEIVER_SYSTEM_ID"),
    environmentId: required("AUDIT_RECEIVER_ENVIRONMENT_ID"),
    chainId: required("AUDIT_RECEIVER_CHAIN_ID"),
    maximumFutureSkewMs,
    allowLegacyV1,
    now: () => new Date(),
  };
  const store = new FileCheckpointStore(storagePath, verificationOptions);
  await store.initialize();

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
      try {
        assertAuthorizedClient(
          request.socket,
          expectedClientUriSan,
          expectedClientFingerprint,
        );

        if (request.method === "GET" && request.url === "/health") {
          sendJson(response, 200, { status: "ok" });
          return;
        }

        if (request.method === "GET" && request.url === "/ready") {
          const status = store.status();
          sendJson(response, status.ready ? 200 : 503, {
            status: status.ready ? "ready" : "not_ready",
            archiveVerified: status.ready,
          });
          return;
        }

        if (request.method === "GET" && request.url === "/v1/status") {
          sendJson(response, 200, {
            status: "ok",
            ...store.status(),
            systemId: verificationOptions.systemId,
            environmentId: verificationOptions.environmentId,
            chainId: verificationOptions.chainId,
          });
          return;
        }

        if (request.method !== "POST" || request.url !== "/v1/checkpoints") {
          sendJson(response, 404, { error: "not_found" });
          return;
        }

        if (
          !String(request.headers["content-type"] ?? "")
            .toLowerCase()
            .startsWith("application/json")
        ) {
          sendJson(response, 415, { error: "content_type_not_supported" });
          return;
        }

        const checkpoint = verifyCheckpoint(
          await parseBody(request),
          verificationOptions,
        );
        const result = await store.append(checkpoint);
        sendJson(response, result.stored ? 201 : 200, result);
      } catch (error) {
        const statusCode =
          error instanceof CheckpointValidationError
            ? error.statusCode
            : error?.statusCode === 403
              ? 403
              : 503;
        sendJson(response, statusCode, {
          error:
            statusCode === 503
              ? "checkpoint_receiver_unavailable"
              : error instanceof Error
                ? error.message
                : "invalid_checkpoint",
        });
      }
    },
  );

  server.maxConnections = readInteger(
    environment.AUDIT_RECEIVER_MAX_CONNECTIONS,
    32,
    1,
    1_024,
  );
  server.headersTimeout = 5_000;
  server.requestTimeout = 10_000;
  server.keepAliveTimeout = 5_000;

  let closing;
  const close = () => {
    if (closing) return closing;
    closing = new Promise((resolveClose, rejectClose) => {
      server.close((error) => {
        if (error) rejectClose(error);
        else resolveClose();
      });
    }).then(() => store.close());
    return closing;
  };

  return { server, store, host, port, close };
}

export function assertAuthorizedClient(
  socket,
  expectedUriSan,
  expectedFingerprint,
) {
  if (!socket.authorized) {
    throw forbidden("Client certificate is not authorized");
  }
  const certificate = socket.getPeerCertificate();
  const alternativeNames = String(certificate.subjectaltname ?? "")
    .split(/,\s*/)
    .map((value) => value.trim());
  if (!alternativeNames.includes(`URI:${expectedUriSan}`)) {
    throw forbidden("Client certificate identity is not allowed");
  }
  const extendedKeyUsage = Array.isArray(certificate.ext_key_usage)
    ? certificate.ext_key_usage
    : [];
  if (!extendedKeyUsage.includes("1.3.6.1.5.5.7.3.2")) {
    throw forbidden(
      "Client certificate is not valid for client authentication",
    );
  }
  if (
    expectedFingerprint &&
    !safeFingerprintEqual(
      normalizeFingerprint(certificate.fingerprint256),
      expectedFingerprint,
    )
  ) {
    throw forbidden("Client certificate fingerprint is not allowed");
  }
}

function forbidden(message) {
  const error = new Error(message);
  error.statusCode = 403;
  return error;
}

function normalizeFingerprint(value) {
  const normalized = String(value ?? "")
    .replaceAll(":", "")
    .trim()
    .toLowerCase();
  if (!normalized) return undefined;
  if (!/^[a-f0-9]{64}$/.test(normalized)) {
    throw new Error("Client certificate SHA-256 fingerprint is invalid");
  }
  return normalized;
}

function safeFingerprintEqual(actual, expected) {
  if (!actual || !expected) return false;
  const actualBytes = Buffer.from(actual, "hex");
  const expectedBytes = Buffer.from(expected, "hex");
  return (
    actualBytes.length === expectedBytes.length &&
    timingSafeEqual(actualBytes, expectedBytes)
  );
}

const parseBody = (request) =>
  new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    let length = 0;
    request.on("data", (chunk) => {
      length += chunk.length;
      if (length > 16 * 1024) {
        rejectBody(
          new CheckpointValidationError("Checkpoint body is too large"),
        );
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => {
      try {
        resolveBody(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        rejectBody(
          new CheckpointValidationError("Checkpoint body is not valid JSON"),
        );
      }
    });
    request.on("error", rejectBody);
  });

function sendJson(response, status, body) {
  if (response.headersSent || response.destroyed) return;
  const encoded = Buffer.from(JSON.stringify(body));
  response.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": encoded.length,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  response.end(encoded);
}

function readInteger(rawValue, fallback, minimum, maximum) {
  const value = Number(rawValue ?? fallback);
  if (!Number.isInteger(value) || value < minimum || value > maximum) {
    throw new Error(
      `Numeric setting must be between ${minimum} and ${maximum}`,
    );
  }
  return value;
}
