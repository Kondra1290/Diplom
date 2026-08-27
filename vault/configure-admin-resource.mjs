import { createDecipheriv, privateDecrypt, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { getVaultRuntimeConfiguration } from "./runtime-config.mjs";

const root = resolve(import.meta.dirname, "..");
const vaultExecutable = resolve(import.meta.dirname, "vault.exe");
const vaultRuntime = getVaultRuntimeConfiguration();
const privateKeyPath = resolve(root, "backend/certs/server-key.pem");
const bootstrapPath = resolve(
  import.meta.dirname,
  "runtime/bootstrap.encrypted.json",
);
const policyPath = resolve(import.meta.dirname, "backend-read.hcl");

function readBootstrap() {
  const envelope = JSON.parse(readFileSync(bootstrapPath, "utf8"));

  if (
    envelope.version !== 1 ||
    envelope.algorithm !== "aes-256-gcm+rsa-oaep-sha256"
  ) {
    throw new Error("Unsupported Vault bootstrap envelope");
  }

  const encryptionKey = privateDecrypt(
    {
      key: readFileSync(privateKeyPath),
      oaepHash: "sha256",
    },
    Buffer.from(envelope.wrappedKey, "base64"),
  );
  const decipher = createDecipheriv(
    "aes-256-gcm",
    encryptionKey,
    Buffer.from(envelope.initializationVector, "base64"),
  );
  decipher.setAuthTag(Buffer.from(envelope.authenticationTag, "base64"));

  const bootstrapJson = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, "base64")),
    decipher.final(),
  ]).toString("utf8");

  return JSON.parse(bootstrapJson);
}

function runVault(args, token, allowFailure = false) {
  const result = spawnSync(vaultExecutable, args, {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      ...vaultRuntime.clientEnvironment,
      VAULT_TOKEN: token,
    },
  });

  if (result.status !== 0 && !allowFailure) {
    throw new Error(
      result.stderr.trim() || `Vault exited with ${result.status}`,
    );
  }

  return result;
}

const bootstrap = readBootstrap();
const rootToken = bootstrap.root_token;

runVault(["policy", "write", "backend-read", policyPath], rootToken);

const existingSecret = runVault(
  ["kv", "get", "-mount=secret", "-format=json", "admin-panel"],
  rootToken,
  true,
);
let secretCreated = false;

if (existingSecret.status !== 0) {
  const errorText = `${existingSecret.stderr}\n${existingSecret.stdout}`;

  if (!errorText.includes("No value found")) {
    throw new Error(
      existingSecret.stderr.trim() ||
        `Vault exited with ${existingSecret.status}`,
    );
  }

  runVault(
    [
      "kv",
      "put",
      "-mount=secret",
      "admin-panel",
      "username=admin-service",
      `password=${randomBytes(24).toString("base64url")}`,
    ],
    rootToken,
  );
  secretCreated = true;
}

process.stdout.write(
  [
    "Vault policy backend-read updated.",
    secretCreated
      ? "Secret admin-panel created."
      : "Secret admin-panel already exists and was preserved.",
    "",
  ].join("\n"),
);
