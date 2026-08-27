import { createCipheriv, publicEncrypt, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { getVaultRuntimeConfiguration } from "./runtime-config.mjs";

const root = resolve(import.meta.dirname, "..");
const vaultExecutable = resolve(import.meta.dirname, "vault.exe");
const vaultRuntime = getVaultRuntimeConfiguration();
const serverCertificatePath = resolve(root, "backend/certs/server-cert.pem");
const runtimeDirectory = resolve(import.meta.dirname, "runtime");
const bootstrapPath = resolve(runtimeDirectory, "bootstrap.encrypted.json");
const policyPath = resolve(import.meta.dirname, "backend-read.hcl");
const configureAppRolePath = resolve(
  import.meta.dirname,
  "configure-approle.mjs",
);

function runVault(args, token) {
  const result = spawnSync(vaultExecutable, args, {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      ...vaultRuntime.clientEnvironment,
      ...(token ? { VAULT_TOKEN: token } : {}),
    },
  });

  if (result.status !== 0) {
    throw new Error(
      result.stderr.trim() || `Vault exited with ${result.status}`,
    );
  }

  return result.stdout.trim();
}

function encryptBootstrap(bootstrapJson) {
  const encryptionKey = randomBytes(32);
  const initializationVector = randomBytes(12);
  const cipher = createCipheriv(
    "aes-256-gcm",
    encryptionKey,
    initializationVector,
  );
  const ciphertext = Buffer.concat([
    cipher.update(bootstrapJson, "utf8"),
    cipher.final(),
  ]);
  const authenticationTag = cipher.getAuthTag();
  const certificate = readFileSync(serverCertificatePath);
  const wrappedKey = publicEncrypt(
    {
      key: certificate,
      oaepHash: "sha256",
    },
    encryptionKey,
  );

  mkdirSync(runtimeDirectory, { recursive: true });
  writeFileSync(
    bootstrapPath,
    `${JSON.stringify(
      {
        version: 1,
        algorithm: "aes-256-gcm+rsa-oaep-sha256",
        initializationVector: initializationVector.toString("base64"),
        authenticationTag: authenticationTag.toString("base64"),
        wrappedKey: wrappedKey.toString("base64"),
        ciphertext: ciphertext.toString("base64"),
      },
      null,
      2,
    )}\n`,
    { encoding: "utf8", mode: 0o600 },
  );
}

const initializationJson = runVault([
  "operator",
  "init",
  "-key-shares=1",
  "-key-threshold=1",
  "-format=json",
]);
const initialization = JSON.parse(initializationJson);

encryptBootstrap(initializationJson);
runVault(["operator", "unseal", initialization.unseal_keys_b64[0]]);

const rootToken = initialization.root_token;
runVault(["secrets", "enable", "-path=secret", "-version=2", "kv"], rootToken);
runVault(["policy", "write", "backend-read", policyPath], rootToken);
runVault(
  [
    "kv",
    "put",
    "-mount=secret",
    "test-app",
    "username=demo-user",
    `password=${randomBytes(24).toString("base64url")}`,
  ],
  rootToken,
);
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

const appRoleConfiguration = spawnSync(
  process.execPath,
  [configureAppRolePath],
  {
    cwd: root,
    encoding: "utf8",
    env: process.env,
  },
);

if (appRoleConfiguration.status !== 0) {
  throw new Error(
    appRoleConfiguration.stderr.trim() ||
      `AppRole configuration exited with ${appRoleConfiguration.status}`,
  );
}

process.stdout.write(
  [
    "Vault initialized, unsealed, and encrypted bootstrap saved.",
    appRoleConfiguration.stdout.trim(),
    "",
  ].join("\n"),
);
