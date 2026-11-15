import { createDecipheriv, privateDecrypt } from "node:crypto";
import { copyFileSync, readFileSync, writeFileSync } from "node:fs";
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
const backendEnvironmentPath = resolve(root, "backend/.env");
const auditPublicKeyPath = resolve(
  import.meta.dirname,
  "runtime/audit-checkpoint-public-key.pem",
);
const auditPublicKeyringPath = resolve(
  import.meta.dirname,
  "runtime/audit-checkpoint-public-keyring.json",
);
const roleName = "password-manager-backend";
const forceRoleRecreation = process.argv.includes("--recreate-role");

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

function listSecretIdAccessors(rootToken) {
  const result = runVault(
    ["list", "-format=json", `auth/approle/role/${roleName}/secret-id`],
    rootToken,
    true,
  );

  if (result.status !== 0) {
    return [];
  }

  const response = JSON.parse(result.stdout);
  const accessors = Array.isArray(response)
    ? response
    : (response.data?.keys ??
      (Array.isArray(response.keys) ? response.keys : []));

  if (!Array.isArray(accessors)) {
    throw new Error("Vault returned an invalid SecretID accessor list");
  }

  return accessors.filter((accessor) => typeof accessor === "string");
}

function revokeSecretIds(rootToken, accessors) {
  for (const accessor of accessors) {
    runVault(
      [
        "write",
        `auth/approle/role/${roleName}/secret-id-accessor/destroy`,
        `secret_id_accessor=${accessor}`,
      ],
      rootToken,
    );
  }
}

function configureAppRole(rootToken) {
  const authMethods = JSON.parse(
    runVault(["auth", "list", "-format=json"], rootToken).stdout,
  );

  if (!authMethods["approle/"]) {
    runVault(["auth", "enable", "approle"], rootToken);
  }

  let previousSecretIdAccessors = listSecretIdAccessors(rootToken);
  const existingRoleResult = runVault(
    ["read", "-format=json", `auth/approle/role/${roleName}`],
    rootToken,
    true,
  );
  let roleExists = existingRoleResult.status === 0;

  if (roleExists) {
    const existingRole = JSON.parse(existingRoleResult.stdout).data ?? {};

    if (forceRoleRecreation || existingRole.local_secret_ids !== true) {
      runVault(["delete", `auth/approle/role/${roleName}`], rootToken);
      previousSecretIdAccessors = [];
      roleExists = false;
    }
  }

  runVault(["policy", "write", "backend-read", policyPath], rootToken);
  const roleArguments = [
    "write",
    `auth/approle/role/${roleName}`,
    "bind_secret_id=true",
    "token_policies=backend-read",
    "token_type=service",
    "token_ttl=15m",
    "token_max_ttl=0",
    "token_explicit_max_ttl=0",
    "token_period=15m",
    "token_no_default_policy=true",
    "secret_id_ttl=10m",
    "secret_id_num_uses=1",
    `secret_id_bound_cidrs=${vaultRuntime.clientCidrsValue}`,
    `token_bound_cidrs=${vaultRuntime.clientCidrsValue}`,
  ];

  if (!roleExists) roleArguments.push("local_secret_ids=true");

  runVault(roleArguments, rootToken);

  const roleId = runVault(
    ["read", "-field=role_id", `auth/approle/role/${roleName}/role-id`],
    rootToken,
  ).stdout.trim();
  if (!roleId) throw new Error("Vault did not return the AppRole RoleID");

  return {
    roleId,
    previousSecretIdAccessors,
  };
}

function configureAuditCheckpointSigning(rootToken) {
  const mounts = JSON.parse(
    runVault(["secrets", "list", "-format=json"], rootToken).stdout,
  );

  if (!mounts["transit/"]) {
    runVault(["secrets", "enable", "transit"], rootToken);
  }

  const keyPath = "transit/keys/pam-audit-checkpoint";
  let keyResult = runVault(["read", "-format=json", keyPath], rootToken, true);

  if (keyResult.status !== 0) {
    runVault(
      [
        "write",
        keyPath,
        "type=ecdsa-p256",
        "exportable=false",
        "allow_plaintext_backup=false",
      ],
      rootToken,
    );
    keyResult = runVault(["read", "-format=json", keyPath], rootToken);
  }

  const keyData = JSON.parse(keyResult.stdout).data ?? {};
  const latestVersion = String(keyData.latest_version ?? "");
  const publicKey = keyData.keys?.[latestVersion]?.public_key;

  if (typeof publicKey !== "string" || !publicKey.includes("PUBLIC KEY")) {
    throw new Error("Vault Transit did not return the checkpoint public key");
  }

  writeFileSync(auditPublicKeyPath, publicKey, "utf8");
  const versions = Object.fromEntries(
    Object.entries(keyData.keys ?? {})
      .filter(
        ([version, value]) =>
          /^[1-9][0-9]*$/.test(version) &&
          typeof value?.public_key === "string" &&
          value.public_key.includes("PUBLIC KEY"),
      )
      .map(([version, value]) => [version, value.public_key]),
  );
  if (Object.keys(versions).length === 0) {
    throw new Error("Vault Transit did not return a checkpoint public keyring");
  }
  writeFileSync(
    auditPublicKeyringPath,
    `${JSON.stringify(
      {
        keyName: "pam-audit-checkpoint",
        latestVersion: Number(latestVersion),
        versions,
      },
      null,
      2,
    )}\n`,
    "utf8",
  );
}

function replaceBackendCredentials(roleId) {
  const backupTimestamp = new Date()
    .toISOString()
    .replaceAll(":", "")
    .replaceAll("-", "")
    .replace(/\..+$/, "")
    .replace("T", "-");
  const backupPath = `${backendEnvironmentPath}.backup-${backupTimestamp}`;

  copyFileSync(backendEnvironmentPath, backupPath);

  const lines = readFileSync(backendEnvironmentPath, "utf8")
    .split(/\r?\n/)
    .filter(
      (line) =>
        !line.startsWith("VAULT_TOKEN=") &&
        !line.startsWith("VAULT_ROLE_ID=") &&
        !line.startsWith("VAULT_SECRET_ID=") &&
        !line.startsWith("VAULT_WRAPPED_SECRET_ID="),
    );
  const addressIndex = lines.findLastIndex((line) =>
    line.startsWith("VAULT_ADDR="),
  );

  if (addressIndex < 0) {
    throw new Error("VAULT_ADDR is missing from backend/.env");
  }

  lines.splice(addressIndex + 1, 0, `VAULT_ROLE_ID=${roleId}`);
  writeFileSync(backendEnvironmentPath, `${lines.join("\n")}\n`, "utf8");

  return backupPath;
}

const bootstrap = readBootstrap();
configureAuditCheckpointSigning(bootstrap.root_token);
const credentials = configureAppRole(bootstrap.root_token);
const backupPath = replaceBackendCredentials(credentials.roleId);
revokeSecretIds(bootstrap.root_token, credentials.previousSecretIdAccessors);

process.stdout.write(
  [
    "Vault AppRole password-manager-backend configured.",
    "Renewable periodic service-token period: 15 minutes.",
    "SecretID is no longer stored in backend/.env. project.ps1 issues a single-use 5-minute wrapping token for every backend start.",
    "Previous AppRole SecretIDs revoked.",
    `Audit checkpoint public key exported: ${auditPublicKeyPath}`,
    `Audit checkpoint public keyring exported: ${auditPublicKeyringPath}`,
    `Environment backup created: ${backupPath}`,
    "",
  ].join("\n"),
);
