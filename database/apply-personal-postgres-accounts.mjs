import { createDecipheriv, privateDecrypt, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import https from "node:https";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import process from "node:process";

import { createPostgresClientConfig } from "../backend/scripts/postgres-client-config.mjs";
import { getVaultRuntimeConfiguration } from "../vault/runtime-config.mjs";

const projectRoot = resolve(import.meta.dirname, "..");
const backendRoot = resolve(projectRoot, "backend");
const require = createRequire(resolve(backendRoot, "package.json"));
const pg = require("pg");
process.loadEnvFile(resolve(backendRoot, ".env"));

const identities = ["petrov", "ivanov"];
const vaultRuntime = getVaultRuntimeConfiguration();
const ca = readFileSync(vaultRuntime.caPath);

function readBootstrap() {
  const envelope = JSON.parse(
    readFileSync(
      resolve(projectRoot, "vault/runtime/bootstrap.encrypted.json"),
      "utf8",
    ),
  );
  const encryptionKey = privateDecrypt(
    {
      key: readFileSync(resolve(backendRoot, "certs/server-key.pem")),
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
  encryptionKey.fill(0);
  return JSON.parse(
    Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, "base64")),
      decipher.final(),
    ]).toString("utf8"),
  );
}

function vaultRequest(path, token, { method = "GET", body } = {}) {
  return new Promise((resolveRequest, rejectRequest) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const request = https.request(
      new URL(path, vaultRuntime.address),
      {
        method,
        ca,
        rejectUnauthorized: true,
        headers: {
          "X-Vault-Token": token,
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
          const raw = Buffer.concat(chunks).toString("utf8");
          if (
            response.statusCode === undefined ||
            response.statusCode < 200 ||
            response.statusCode >= 300
          ) {
            rejectRequest(
              new Error(
                `Vault request failed with status ${response.statusCode}`,
              ),
            );
            return;
          }
          resolveRequest(raw ? JSON.parse(raw) : {});
        });
      },
    );
    request.setTimeout(5_000, () =>
      request.destroy(new Error("Vault request timed out")),
    );
    request.on("error", rejectRequest);
    if (payload) request.write(payload);
    request.end();
  });
}

function encodedSecretPath(mount, path) {
  const encodedPath = path
    .split("/")
    .map((part) => encodeURIComponent(part))
    .join("/");
  return `/v1/${encodeURIComponent(mount)}/data/${encodedPath}`;
}

async function readVaultSecret(mount, path, token) {
  const response = await vaultRequest(encodedSecretPath(mount, path), token);
  return {
    data: response.data?.data,
    version: response.data?.metadata?.version,
  };
}

async function writeVaultSecret(mount, path, data, version, token) {
  await vaultRequest(encodedSecretPath(mount, path), token, {
    method: "POST",
    body: { data, options: { cas: version } },
  });
}

async function formattedCommand(client, template, values) {
  const placeholders = values
    .map((_value, index) => `$${index + 1}::text`)
    .join(", ");
  const result = await client.query(
    `SELECT format('${template.replaceAll("'", "''")}', ${placeholders}) AS command`,
    values,
  );
  return result.rows[0].command;
}

async function configureIdentityRole(client, username, password) {
  const exists = await client.query(
    "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1) AS exists",
    [username],
  );
  if (!exists.rows[0].exists) {
    const createRole = await formattedCommand(
      client,
      "CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1",
      [username],
    );
    await client.query(createRole);
  }

  const memberships = await client.query(
    `SELECT parent.rolname
       FROM pg_auth_members membership
       JOIN pg_roles parent ON parent.oid = membership.roleid
       JOIN pg_roles member ON member.oid = membership.member
      WHERE member.rolname = $1`,
    [username],
  );
  for (const membership of memberships.rows) {
    const revokeMembership = await formattedCommand(
      client,
      "REVOKE %I FROM %I",
      [membership.rolname, username],
    );
    await client.query(revokeMembership);
  }

  const alterRole = await formattedCommand(
    client,
    "ALTER ROLE %I LOGIN PASSWORD %L VALID UNTIL 'infinity' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1",
    [username, password],
  );
  await client.query(alterRole);

  const role = await formattedCommand(client, "%I", [username]);
  await client.query(
    `REVOKE ALL PRIVILEGES ON DATABASE "protected_resource_demo" FROM ${role}`,
  );
  await client.query(
    `GRANT CONNECT ON DATABASE "protected_resource_demo" TO ${role}`,
  );
  await client.query(`REVOKE ALL ON SCHEMA "demo" FROM ${role}`);
  await client.query(`REVOKE ALL ON ALL TABLES IN SCHEMA "demo" FROM ${role}`);
  await client.query(
    `REVOKE ALL ON ALL SEQUENCES IN SCHEMA "demo" FROM ${role}`,
  );
  await client.query(
    `REVOKE ALL ON ALL FUNCTIONS IN SCHEMA "demo" FROM ${role}`,
  );
  await client.query(`ALTER ROLE ${role} SET statement_timeout = '5s'`);
  await client.query(
    `ALTER ROLE ${role} SET default_transaction_read_only = on`,
  );
}

const bootstrap = readBootstrap();
let rootToken = bootstrap.root_token;
bootstrap.root_token = "";
const pam = new pg.Client(createPostgresClientConfig());
let target;
const passwords = new Map();
const previousSecrets = new Map();
const writtenVersions = new Map();

try {
  await pam.connect();
  const privilegedReference = await pam.query(
    `SELECT reference.vault_mount, reference.vault_path
       FROM resources resource
       JOIN credential_references reference
         ON reference.id = resource.credential_reference_id
      WHERE resource.code = 'postgres-superuser-test'
        AND reference.active = true`,
  );
  if (privilegedReference.rowCount !== 1) {
    throw new Error("Active PostgreSQL superuser credential was not found");
  }

  const privileged = privilegedReference.rows[0];
  const superuserSecret = await readVaultSecret(
    privileged.vault_mount,
    privileged.vault_path,
    rootToken,
  );
  if (!superuserSecret.data?.username || !superuserSecret.data?.password) {
    throw new Error("PostgreSQL superuser secret is incomplete");
  }

  const references = await pam.query(
    `SELECT owner_username, vault_mount, vault_path
       FROM credential_references
      WHERE owner_username = ANY($1::varchar[])
        AND connector_type = 'postgres_broker'
        AND active = true`,
    [identities],
  );
  if (references.rowCount !== identities.length) {
    throw new Error("Personal PostgreSQL credential references are incomplete");
  }

  for (const identity of identities) {
    const reference = references.rows.find(
      (item) => item.owner_username === identity,
    );
    const previous = await readVaultSecret(
      reference.vault_mount,
      reference.vault_path,
      rootToken,
    );
    if (!previous.data || !Number.isInteger(previous.version)) {
      throw new Error(`Existing Vault secret is missing for ${identity}`);
    }
    previousSecrets.set(identity, { reference, ...previous });
    passwords.set(identity, randomBytes(36).toString("base64url"));
  }

  try {
    for (const identity of identities) {
      const previous = previousSecrets.get(identity);
      await writeVaultSecret(
        previous.reference.vault_mount,
        previous.reference.vault_path,
        { username: identity, password: passwords.get(identity) },
        previous.version,
        rootToken,
      );
      writtenVersions.set(identity, previous.version + 1);
    }

    target = new pg.Client(
      createPostgresClientConfig({
        host: process.env.POSTGRES_RESOURCE_HOST,
        port: Number(process.env.POSTGRES_RESOURCE_PORT),
        user: superuserSecret.data.username,
        password: superuserSecret.data.password,
        database: "protected_resource_demo",
        sslPrefix: "POSTGRES_RESOURCE_SSL",
      }),
    );
    await target.connect();
    await target.query("BEGIN");
    for (const identity of identities) {
      await configureIdentityRole(target, identity, passwords.get(identity));
    }
    await target.query("COMMIT");
  } catch (error) {
    if (target) await target.query("ROLLBACK").catch(() => undefined);
    for (const [identity, version] of writtenVersions) {
      const previous = previousSecrets.get(identity);
      await writeVaultSecret(
        previous.reference.vault_mount,
        previous.reference.vault_path,
        previous.data,
        version,
        rootToken,
      ).catch(() => undefined);
    }
    throw error;
  }

  for (const identity of identities) {
    const verification = new pg.Client(
      createPostgresClientConfig({
        host: process.env.POSTGRES_RESOURCE_HOST,
        port: Number(process.env.POSTGRES_RESOURCE_PORT),
        user: identity,
        password: passwords.get(identity),
        database: "protected_resource_demo",
        sslPrefix: "POSTGRES_RESOURCE_SSL",
      }),
    );
    await verification.connect();
    try {
      const result = await verification.query(
        `SELECT session_user,
                current_user,
                has_database_privilege(current_user, current_database(), 'CONNECT') AS can_connect,
                has_schema_privilege(current_user, 'demo', 'USAGE') AS can_use_demo`,
      );
      const row = result.rows[0];
      if (
        row.session_user !== identity ||
        row.current_user !== identity ||
        row.can_connect !== true ||
        row.can_use_demo !== false
      ) {
        throw new Error(
          `Personal PostgreSQL role verification failed for ${identity}`,
        );
      }
      let dataAccessDenied = false;
      try {
        await verification.query("SELECT * FROM demo.assets LIMIT 1");
      } catch (error) {
        dataAccessDenied = error?.code === "42501";
      }
      if (!dataAccessDenied) {
        throw new Error(`Data access is not denied for ${identity}`);
      }
    } finally {
      await verification.end();
    }
  }

  await pam.query(
    `UPDATE credential_references
        SET verification_status = 'OK',
            verification_error = NULL,
            last_verified_at = now(),
            updated_at = now()
      WHERE owner_username = ANY($1::varchar[])
        AND connector_type = 'postgres_broker'
        AND active = true`,
    [identities],
  );

  process.stdout.write(
    "Personal PostgreSQL accounts created and verified: petrov, ivanov. Data privileges: none.\n",
  );
} finally {
  for (const identity of identities) passwords.set(identity, "");
  rootToken = "";
  if (target) await target.end().catch(() => undefined);
  await pam.end().catch(() => undefined);
}
