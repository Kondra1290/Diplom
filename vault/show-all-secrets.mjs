import { createDecipheriv, privateDecrypt } from "node:crypto";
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
const showValues = process.argv.includes("--show-values");

function readBootstrap() {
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
    return JSON.parse(plaintext.toString("utf8"));
  } finally {
    encryptionKey.fill(0);
    plaintext.fill(0);
  }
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

function listKeys(token, prefix = "") {
  const metadataPath = prefix ? `secret/metadata/${prefix}` : "secret/metadata";
  const result = runVault(["list", "-format=json", metadataPath], token, true);
  if (result.status !== 0) return [];
  const parsed = JSON.parse(result.stdout);
  const keys = Array.isArray(parsed) ? parsed : (parsed.data?.keys ?? []);
  const paths = [];

  for (const key of keys) {
    if (key.endsWith("/")) {
      paths.push(...listKeys(token, `${prefix}${key}`));
    } else {
      paths.push(`${prefix}${key}`);
    }
  }

  return paths;
}

const bootstrap = readBootstrap();

try {
  const paths = listKeys(bootstrap.root_token).sort();

  for (const path of paths) {
    const result = runVault(
      ["kv", "get", "-format=json", `secret/${path}`],
      bootstrap.root_token,
      true,
    );

    if (result.status !== 0) {
      const metadataResult = runVault(
        ["kv", "metadata", "get", "-format=json", `secret/${path}`],
        bootstrap.root_token,
        true,
      );
      const metadata =
        metadataResult.status === 0
          ? (JSON.parse(metadataResult.stdout).data ?? {})
          : {};

      process.stdout.write(`===== secret/${path} =====\n`);
      process.stdout.write(
        `${JSON.stringify(
          {
            readable: false,
            currentVersion: metadata.current_version ?? null,
            oldestVersion: metadata.oldest_version ?? null,
            versions: Object.fromEntries(
              Object.entries(metadata.versions ?? {}).map(
                ([version, value]) => [
                  version,
                  {
                    createdTime: value.created_time,
                    deletionTime: value.deletion_time || null,
                    destroyed: Boolean(value.destroyed),
                  },
                ],
              ),
            ),
            error: result.stderr.trim() || "Vault secret version is unreadable",
            values: "<hidden>",
          },
          null,
          2,
        )}\n\n`,
      );
      continue;
    }

    const response = JSON.parse(result.stdout);
    const data = response.data?.data ?? {};
    const metadata = response.data?.metadata ?? {};

    process.stdout.write(`===== secret/${path} =====\n`);
    if (showValues) {
      process.stdout.write(`${JSON.stringify(data, null, 2)}\n\n`);
    } else {
      process.stdout.write(
        `${JSON.stringify(
          {
            version: metadata.version,
            createdTime: metadata.created_time,
            fields: Object.keys(data).sort(),
            values: "<hidden>",
          },
          null,
          2,
        )}\n\n`,
      );
    }
  }
} finally {
  bootstrap.root_token = "";
}
