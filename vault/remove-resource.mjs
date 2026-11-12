import { createDecipheriv, privateDecrypt } from "node:crypto";
import {
  copyFileSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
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

function parseArguments(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument !== "--mount" && argument !== "--path") {
      throw new Error(`Unknown argument: ${argument}`);
    }
    const value = argv[index + 1];
    if (!value || value.startsWith("--")) {
      throw new Error(`Missing value for ${argument}`);
    }
    options[argument.slice(2)] = value;
    index += 1;
  }
  if (!options.mount || !/^[A-Za-z0-9_-]{1,128}$/.test(options.mount)) {
    throw new Error("Vault mount is invalid");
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
  return options;
}

function readRootToken() {
  const envelope = JSON.parse(readFileSync(bootstrapPath, "utf8"));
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
  const bootstrap = JSON.parse(
    Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, "base64")),
      decipher.final(),
    ]).toString("utf8"),
  );
  return bootstrap.root_token;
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
    throw new Error(result.stderr.trim() || `Vault exited with ${result.status}`);
  }
  return result;
}

function removePolicyBlock(policy, mount, path) {
  const escapedPath = `${mount}/data/${path}`.replace(
    /[.*+?^${}()|[\]\\]/g,
    "\\$&",
  );
  return policy
    .replace(
      new RegExp(`(?:\\r?\\n)*path\\s+"${escapedPath}"\\s*\\{[\\s\\S]*?\\}(?:\\r?\\n)*`, "g"),
      "\n\n",
    )
    .replace(/\n{3,}/g, "\n\n")
    .trimEnd()
    .concat("\n");
}

const options = parseArguments(process.argv.slice(2));
const rootToken = readRootToken();
const originalPolicy = readFileSync(policyPath, "utf8");
const updatedPolicy = removePolicyBlock(
  originalPolicy,
  options.mount,
  options.path,
);

const secretDeletion = runVault(
  ["kv", "metadata", "delete", `-mount=${options.mount}`, options.path],
  rootToken,
  true,
);
if (
  secretDeletion.status !== 0 &&
  !`${secretDeletion.stdout}\n${secretDeletion.stderr}`.includes("No value found")
) {
  throw new Error(
    secretDeletion.stderr.trim() ||
      `Vault secret deletion exited with ${secretDeletion.status}`,
  );
}

if (updatedPolicy !== originalPolicy) {
  const backupDirectory = resolve(import.meta.dirname, "runtime/policy-backups");
  mkdirSync(backupDirectory, { recursive: true });
  const timestamp = new Date().toISOString().replace(/[:.-]/g, "");
  copyFileSync(
    policyPath,
    resolve(backupDirectory, `backend-read-${timestamp}.hcl`),
  );
  writeFileSync(policyPath, updatedPolicy, "utf8");
}

runVault(["policy", "write", "backend-read", policyPath], rootToken);
process.stdout.write(`Removed Vault resource ${options.mount}/${options.path}.\n`);
