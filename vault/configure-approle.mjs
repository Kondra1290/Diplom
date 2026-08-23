import { createDecipheriv, privateDecrypt } from "node:crypto";
import { copyFileSync, readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const vaultExecutable = resolve(import.meta.dirname, "vault.exe");
const caPath = resolve(root, "backend/certs/ca-cert.pem");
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
const roleName = "password-manager-backend";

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
      VAULT_ADDR: "https://localhost:8300",
      VAULT_CACERT: caPath,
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

    if (existingRole.local_secret_ids !== true) {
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
    "token_type=batch",
    "token_ttl=15m",
    "token_max_ttl=15m",
    "token_no_default_policy=true",
    "secret_id_ttl=168h",
    "secret_id_num_uses=1000",
    "secret_id_bound_cidrs=127.0.0.1/32,::1/128",
    "token_bound_cidrs=127.0.0.1/32,::1/128",
  ];

  if (!roleExists) roleArguments.push("local_secret_ids=true");

  runVault(
    roleArguments,
    rootToken,
  );

  const roleId = runVault(
    ["read", "-field=role_id", `auth/approle/role/${roleName}/role-id`],
    rootToken,
  ).stdout.trim();
  const secretIdResponse = JSON.parse(
    runVault(
      [
        "write",
        "-f",
        "-format=json",
        `auth/approle/role/${roleName}/secret-id`,
      ],
      rootToken,
    ).stdout,
  );
  const secretIdData = secretIdResponse.data ?? secretIdResponse;
  const secretId = secretIdData.secret_id;
  const secretIdAccessor = secretIdData.secret_id_accessor;

  if (
    !roleId ||
    typeof secretId !== "string" ||
    !secretId ||
    typeof secretIdAccessor !== "string" ||
    !secretIdAccessor
  ) {
    throw new Error("Vault did not return AppRole credentials");
  }

  return {
    roleId,
    secretId,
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
}

function replaceBackendCredentials(roleId, secretId) {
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
        !line.startsWith("VAULT_SECRET_ID="),
    );
  const addressIndex = lines.findLastIndex((line) =>
    line.startsWith("VAULT_ADDR="),
  );

  if (addressIndex < 0) {
    throw new Error("VAULT_ADDR is missing from backend/.env");
  }

  lines.splice(
    addressIndex + 1,
    0,
    `VAULT_ROLE_ID=${roleId}`,
    `VAULT_SECRET_ID=${secretId}`,
  );
  writeFileSync(backendEnvironmentPath, `${lines.join("\n")}\n`, "utf8");

  return backupPath;
}

const bootstrap = readBootstrap();
configureAuditCheckpointSigning(bootstrap.root_token);
const credentials = configureAppRole(bootstrap.root_token);
const backupPath = replaceBackendCredentials(
  credentials.roleId,
  credentials.secretId,
);
revokeSecretIds(bootstrap.root_token, credentials.previousSecretIdAccessors);

process.stdout.write(
  [
    "Vault AppRole password-manager-backend configured.",
    "Short-lived batch token TTL: 15 minutes.",
    "SecretID TTL: 7 days, maximum 1000 logins; login and issued tokens are bound to IPv4/IPv6 loopback.",
    "Previous AppRole SecretIDs revoked.",
    `Audit checkpoint public key exported: ${auditPublicKeyPath}`,
    `Environment backup created: ${backupPath}`,
    "",
  ].join("\n"),
);
