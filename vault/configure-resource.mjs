import {
  createDecipheriv,
  privateDecrypt,
} from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { spawnSync } from "node:child_process";
import https from "node:https";
import { resolve } from "node:path";
import { getVaultRuntimeConfiguration } from "./runtime-config.mjs";

const root = resolve(import.meta.dirname, "..");
const vaultExecutable = resolve(import.meta.dirname, "vault.exe");
const vaultRuntime = getVaultRuntimeConfiguration();
const caPath = vaultRuntime.caPath;
const privateKeyPath = resolve(root, "backend/certs/server-key.pem");
const bootstrapPath = resolve(
  import.meta.dirname,
  "runtime/bootstrap.encrypted.json",
);
const policyPath = resolve(import.meta.dirname, "backend-read.hcl");
const environmentPath = resolve(root, "backend/.env");

function usage() {
  return [
    "Usage:",
    "  node vault/configure-resource.mjs --mount <mount> --path <path> --secret-file <json> [--overwrite]",
    "  node vault/configure-resource.mjs --mount <mount> --path <path> --policy-only",
    "Options:",
    "  --dry-run      Validate and show the planned action without changing files or Vault.",
    "  --overwrite    Replace an existing Vault secret with the supplied JSON file.",
    "  --policy-only  Add and apply read policy without creating a secret.",
    "",
  ].join("\n");
}

function parseArguments(argv) {
  const options = {
    dryRun: false,
    overwrite: false,
    policyOnly: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];

    if (argument === "--dry-run") {
      options.dryRun = true;
    } else if (argument === "--overwrite") {
      options.overwrite = true;
    } else if (argument === "--policy-only") {
      options.policyOnly = true;
    } else if (argument === "--mount" || argument === "--path") {
      const value = argv[index + 1];

      if (!value || value.startsWith("--")) {
        throw new Error(`Missing value for ${argument}`);
      }

      options[argument.slice(2)] = value;
      index += 1;
    } else if (argument === "--secret-file") {
      const value = argv[index + 1];

      if (!value || value.startsWith("--")) {
        throw new Error("Missing value for --secret-file");
      }

      options.secretFile = resolve(process.cwd(), value);
      index += 1;
    } else if (argument === "--help" || argument === "-h") {
      process.stdout.write(usage());
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${argument}`);
    }
  }

  if (!options.mount || !/^[A-Za-z0-9_-]{1,128}$/.test(options.mount)) {
    throw new Error("Vault mount must contain only letters, digits, _ or -");
  }

  if (
    !options.path ||
    options.path.startsWith("/") ||
    options.path.includes("//") ||
    options.path.split("/").includes("..") ||
    !/^[A-Za-z0-9._/-]{1,512}$/.test(options.path)
  ) {
    throw new Error("Vault path is invalid");
  }

  if (!options.policyOnly && !options.secretFile) {
    throw new Error("--secret-file is required unless --policy-only is used");
  }

  if (options.secretFile) {
    if (!existsSync(options.secretFile)) {
      throw new Error(`Secret JSON file was not found: ${options.secretFile}`);
    }

    const secret = JSON.parse(readFileSync(options.secretFile, "utf8"));

    if (
      !secret ||
      Array.isArray(secret) ||
      typeof secret !== "object" ||
      Object.keys(secret).length === 0
    ) {
      throw new Error("Secret JSON must be a non-empty object");
    }
  }

  return options;
}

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

  return JSON.parse(
    Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, "base64")),
      decipher.final(),
    ]).toString("utf8"),
  );
}

function readEnvironment() {
  const settings = new Map();

  for (const line of readFileSync(environmentPath, "utf8").split(/\r?\n/)) {
    const match = line.match(/^\s*([^#=\s]+)\s*=\s*(.*)\s*$/);

    if (match) {
      settings.set(match[1], match[2].replace(/^['"]|['"]$/g, ""));
    }
  }

  return settings;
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

function requestVault(
  path,
  { method = "GET", token, body, allowedStatuses = [] } = {},
) {
  return new Promise((resolveRequest, rejectRequest) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const request = https.request(
      new URL(path, vaultRuntime.address),
      {
        method,
        ca: readFileSync(caPath),
        rejectUnauthorized: true,
        headers: {
          ...(token ? { "X-Vault-Token": token } : {}),
          ...(payload
            ? {
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(payload),
              }
            : {}),
        },
      },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () => {
          const responseBody = Buffer.concat(chunks).toString("utf8");

          if (
            response.statusCode === undefined ||
            ((response.statusCode < 200 || response.statusCode >= 300) &&
              !allowedStatuses.includes(response.statusCode))
          ) {
            let vaultErrors = "";
            try {
              const parsed = responseBody ? JSON.parse(responseBody) : {};
              if (Array.isArray(parsed.errors)) {
                vaultErrors = parsed.errors
                  .map((value) => String(value))
                  .join("; ")
                  .slice(0, 500);
              }
            } catch {
              vaultErrors = "";
            }
            rejectRequest(
              new Error(
                `Vault API ${method} ${new URL(path, vaultRuntime.address).pathname} failed with status ${response.statusCode}${vaultErrors ? `: ${vaultErrors}` : ""}`,
              ),
            );
            return;
          }

          if (allowedStatuses.includes(response.statusCode)) {
            resolveRequest({ statusCode: response.statusCode });
            return;
          }

          try {
            resolveRequest(responseBody ? JSON.parse(responseBody) : {});
          } catch {
            rejectRequest(new Error("Vault API returned invalid JSON"));
          }
        });
      },
    );

    request.setTimeout(5000, () => {
      request.destroy(new Error("Vault API request timed out"));
    });
    request.on("error", rejectRequest);

    if (payload) {
      request.write(payload);
    }

    request.end();
  });
}

function createPolicy(originalPolicy, mount, path) {
  const vaultDataPath = `${mount}/data/${path}`;
  const policyBlock = [
    `path "${vaultDataPath}" {`,
    '  capabilities = ["read"]',
    "}",
  ].join("\n");
  const escapedPath = vaultDataPath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const existingBlock = new RegExp(
    `path\\s+"${escapedPath}"\\s*\\{[\\s\\S]*?\\}`,
  );

  if (existingBlock.test(originalPolicy)) {
    return { policy: originalPolicy, changed: false };
  }

  return {
    policy: `${originalPolicy.trimEnd()}\n\n${policyBlock}\n`,
    changed: true,
  };
}

function timestamp() {
  return new Date()
    .toISOString()
    .replaceAll(":", "")
    .replaceAll("-", "")
    .replace(/\..+$/, "")
    .replace("T", "-");
}

const options = parseArguments(process.argv.slice(2));
const originalPolicy = readFileSync(policyPath, "utf8");
const policyUpdate = createPolicy(
  originalPolicy,
  options.mount,
  options.path,
);

process.stdout.write(
  [
    `Vault resource: ${options.mount}/${options.path}`,
    `Policy change required: ${policyUpdate.changed ? "yes" : "no"}`,
    `Secret operation: ${
      options.policyOnly
        ? "none"
        : options.overwrite
          ? "create or replace"
          : "create only when absent"
    }`,
  ].join("\n") + "\n",
);

if (options.dryRun) {
  process.stdout.write("Dry run completed. No files or Vault data changed.\n");
  process.exit(0);
}

const bootstrap = readBootstrap();
const rootToken = bootstrap.root_token;
let secretChanged = false;

if (!options.policyOnly) {
  if (options.overwrite) {
    runVault(
      [
        "kv",
        "put",
        `-mount=${options.mount}`,
        options.path,
        `@${options.secretFile}`,
      ],
      rootToken,
    );
    secretChanged = true;
  } else {
    const existing = runVault(
      [
        "kv",
        "get",
        `-mount=${options.mount}`,
        "-format=json",
        options.path,
      ],
      rootToken,
      true,
    );

    if (existing.status === 0) {
      process.stdout.write("Existing Vault secret was preserved.\n");
    } else {
      const errorText = `${existing.stderr}\n${existing.stdout}`;

      if (!errorText.includes("No value found")) {
        throw new Error(
          existing.stderr.trim() || `Vault exited with ${existing.status}`,
        );
      }

      runVault(
        [
          "kv",
          "put",
          `-mount=${options.mount}`,
          options.path,
          `@${options.secretFile}`,
        ],
        rootToken,
      );
      secretChanged = true;
    }
  }
}

let policyBackupPath;

if (policyUpdate.changed) {
  const backupDirectory = resolve(
    import.meta.dirname,
    "runtime/policy-backups",
  );
  mkdirSync(backupDirectory, { recursive: true });
  policyBackupPath = resolve(
    backupDirectory,
    `backend-read-${timestamp()}.hcl`,
  );
  copyFileSync(policyPath, policyBackupPath);
  writeFileSync(policyPath, policyUpdate.policy, "utf8");
}

try {
  runVault(["policy", "write", "backend-read", policyPath], rootToken);
} catch (error) {
  if (policyBackupPath) {
    copyFileSync(policyBackupPath, policyPath);
    runVault(["policy", "write", "backend-read", policyPath], rootToken, true);
  }

  throw error;
}

const roleName = "password-manager-backend";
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
const secretId = secretIdResponse.data?.secret_id;
const secretIdAccessor = secretIdResponse.data?.secret_id_accessor;

if (!roleId || !secretId || !secretIdAccessor) {
  throw new Error("Vault did not issue temporary AppRole credentials");
}

let appRoleToken;
try {
  const loginResponse = await requestVault("/v1/auth/approle/login", {
    method: "POST",
    body: {
      role_id: roleId,
      secret_id: secretId,
    },
  });
  appRoleToken = loginResponse.auth?.client_token;

  if (!appRoleToken) {
    throw new Error("Vault AppRole login did not return a token");
  }

  const encodedSecretPath = options.path
    .split("/")
    .map((part) => encodeURIComponent(part))
    .join("/");
  await requestVault(
    `/v1/${encodeURIComponent(options.mount)}/data/${encodedSecretPath}`,
    {
      token: appRoleToken,
      allowedStatuses: options.policyOnly ? [404] : [],
    },
  );
} finally {
  if (appRoleToken) {
    runVault(["token", "revoke", appRoleToken], rootToken, true);
  }
  runVault(
    [
      "write",
      `auth/approle/role/${roleName}/secret-id-accessor/destroy`,
      `secret_id_accessor=${secretIdAccessor}`,
    ],
    rootToken,
    true,
  );
}

process.stdout.write(
  [
    "Vault policy backend-read applied.",
    secretChanged
      ? "Secret was written from the JSON file."
      : options.policyOnly
        ? "Secret was not changed."
        : "Existing secret was not changed.",
    "Backend AppRole read access verified.",
    policyBackupPath ? `Policy backup: ${policyBackupPath}` : "",
    "",
  ]
    .filter(Boolean)
    .join("\n"),
);
