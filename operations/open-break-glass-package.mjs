import {
  constants,
  createDecipheriv,
  createHash,
  createPrivateKey,
  privateDecrypt,
} from "node:crypto";
import { appendFile, readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { emitKeypressEvents } from "node:readline";

const args = new Map();
for (let index = 2; index < process.argv.length; index += 2) {
  args.set(process.argv[index], process.argv[index + 1]);
}

const required = (name) => {
  const value = args.get(name)?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
};

const readHidden = (prompt) =>
  new Promise((resolveInput, rejectInput) => {
    if (!process.stdin.isTTY) {
      rejectInput(new Error("An interactive terminal is required"));
      return;
    }
    process.stdout.write(prompt);
    emitKeypressEvents(process.stdin);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    const characters = [];
    const finish = (error) => {
      process.stdin.off("keypress", onKeypress);
      process.stdin.setRawMode(false);
      process.stdin.pause();
      process.stdout.write("\n");
      if (error) rejectInput(error);
      else resolveInput(characters.join(""));
    };
    const onKeypress = (text, key) => {
      if (key?.ctrl && key?.name === "c") finish(new Error("Cancelled"));
      else if (key?.name === "return" || key?.name === "enter") finish();
      else if (key?.name === "backspace") characters.pop();
      else if (text && !key?.ctrl && !key?.meta) characters.push(text);
    };
    process.stdin.on("keypress", onKeypress);
  });

const packagePath = resolve(required("--package"));
const privateKeyPath = resolve(required("--private-key"));
const confirmation = await readHidden(
  "Type OPEN-BREAK-GLASS to reveal the emergency credential: ",
);

if (confirmation !== "OPEN-BREAK-GLASS") throw new Error("Cancelled");

const passphrase = await readHidden("Recovery private-key passphrase: ");
const packageBytes = await readFile(packagePath);
const envelope = JSON.parse(packageBytes.toString("utf8"));

if (
  ![1, 2].includes(envelope.version) ||
  envelope.algorithm !== "aes-256-gcm+rsa-oaep-sha256"
) {
  throw new Error("Unsupported break-glass package");
}

if (
  envelope.version >= 2 &&
  (!envelope.expiresAt || Date.parse(envelope.expiresAt) <= Date.now())
) {
  throw new Error(
    "Break-glass package has expired and must be replaced before it can be opened",
  );
}

const privateKey = createPrivateKey({
  key: await readFile(privateKeyPath),
  passphrase,
});
const encryptionKey = privateDecrypt(
  {
    key: privateKey,
    padding: constants.RSA_PKCS1_OAEP_PADDING,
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
  const credential = JSON.parse(plaintext.toString("utf8"));
  const packageDigest = createHash("sha256").update(packageBytes).digest("hex");
  const incident = {
    usedAt: new Date().toISOString(),
    operator: process.env.USERNAME || process.env.USER || "unknown",
    target: credential.target,
    packageId: credential.packageId ?? null,
    credentialVersion: credential.credentialVersion ?? null,
    packageDigest,
  };
  const incidentPath = resolve(
    args.get("--incident-log") ||
      `${dirname(packagePath)}/break-glass-incidents.ndjson`,
  );
  await appendFile(incidentPath, `${JSON.stringify(incident)}\n`, {
    encoding: "utf8",
    mode: 0o600,
    flag: "a",
  });

  process.stdout.write(`Target: ${credential.target}\n`);
  process.stdout.write(`Package ID: ${credential.packageId ?? "legacy"}\n`);
  process.stdout.write(`Username: ${credential.username}\n`);
  process.stdout.write(`Password: ${credential.password}\n`);
  process.stdout.write(`Offline incident recorded: ${incidentPath}\n`);
  process.stdout.write(
    "After PAM recovery, rotate this emergency password and replace the offline package.\n",
  );
} finally {
  encryptionKey.fill(0);
  plaintext.fill(0);
  packageBytes.fill(0);
}
