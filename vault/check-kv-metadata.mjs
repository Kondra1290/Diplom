import { createDecipheriv, privateDecrypt } from "node:crypto";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { getVaultRuntimeConfiguration } from "./runtime-config.mjs";

const allowedPaths = new Set(["ldap-service-account", "grafana"]);
const requestedPath = process.argv[2] ?? "";

if (!allowedPaths.has(requestedPath)) {
  throw new Error(
    `Unsupported metadata path. Allowed values: ${[...allowedPaths].join(", ")}`,
  );
}

const projectRoot = resolve(import.meta.dirname, "..");
const vaultExecutable = resolve(import.meta.dirname, "vault.exe");
const bootstrapPath = resolve(
  import.meta.dirname,
  "runtime/bootstrap.encrypted.json",
);
const privateKeyPath = resolve(projectRoot, "backend/certs/server-key.pem");
const runtime = getVaultRuntimeConfiguration();

function readRootToken() {
  const envelope = JSON.parse(readFileSync(bootstrapPath, "utf8"));
  const encryptionKey = privateDecrypt(
    { key: readFileSync(privateKeyPath), oaepHash: "sha256" },
    Buffer.from(envelope.wrappedKey, "base64"),
  );
  const decipher = createDecipheriv(
    "aes-256-gcm",
    encryptionKey,
    Buffer.from(envelope.initializationVector, "base64"),
  );
  decipher.setAuthTag(Buffer.from(envelope.authenticationTag, "base64"));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, "base64")),
    decipher.final(),
  ]);

  try {
    return JSON.parse(plaintext.toString("utf8")).root_token;
  } finally {
    encryptionKey.fill(0);
    plaintext.fill(0);
  }
}

let rootToken = readRootToken();

try {
  const result = spawnSync(
    vaultExecutable,
    ["kv", "metadata", "get", "-format=json", `secret/${requestedPath}`],
    {
      cwd: projectRoot,
      encoding: "utf8",
      env: {
        ...process.env,
        ...runtime.clientEnvironment,
        VAULT_TOKEN: rootToken,
      },
    },
  );

  if (result.status !== 0) {
    throw new Error(
      result.stderr.trim() || `Vault exited with ${result.status}`,
    );
  }

  const metadata = JSON.parse(result.stdout).data ?? {};
  const versions = Object.fromEntries(
    Object.entries(metadata.versions ?? {}).map(([version, value]) => [
      version,
      {
        createdTime: value.created_time,
        deletionTime: value.deletion_time || null,
        destroyed: Boolean(value.destroyed),
      },
    ]),
  );

  process.stdout.write(
    `${JSON.stringify(
      {
        path: `secret/${requestedPath}`,
        currentVersion: metadata.current_version ?? null,
        oldestVersion: metadata.oldest_version ?? null,
        versions,
      },
      null,
      2,
    )}\n`,
  );
} finally {
  rootToken = "";
}
