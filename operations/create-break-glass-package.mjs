import {
  createCipheriv,
  createHash,
  createPublicKey,
  publicEncrypt,
  randomBytes,
} from "node:crypto";
import { constants } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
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
      if (key?.ctrl && key?.name === "c") {
        finish(new Error("Cancelled"));
      } else if (key?.name === "return" || key?.name === "enter") {
        finish();
      } else if (key?.name === "backspace") {
        characters.pop();
      } else if (text && !key?.ctrl && !key?.meta) {
        characters.push(text);
      }
    };

    process.stdin.on("keypress", onKeypress);
  });

const target = required("--target");
const username = required("--username");
const recipientPath = resolve(required("--recipient-cert"));
const outputPath = resolve(required("--out"));
const password = await readHidden("Emergency account password: ");
const confirmation = await readHidden("Emergency account password again: ");

if (!password || password !== confirmation) {
  throw new Error("Passwords are empty or do not match");
}

const createdAt = new Date().toISOString();
const recipientCertificate = await readFile(recipientPath);
const recipientKey = createPublicKey(recipientCertificate);
const encryptionKey = randomBytes(32);
const initializationVector = randomBytes(12);
const cipher = createCipheriv(
  "aes-256-gcm",
  encryptionKey,
  initializationVector,
);
const plaintext = Buffer.from(
  JSON.stringify({ target, username, password, createdAt }),
  "utf8",
);
const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
const authenticationTag = cipher.getAuthTag();
const wrappedKey = publicEncrypt(
  {
    key: recipientKey,
    padding: constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: "sha256",
  },
  encryptionKey,
);
const recipientFingerprint = createHash("sha256")
  .update(recipientKey.export({ type: "spki", format: "der" }))
  .digest("hex");
const envelope = {
  version: 1,
  algorithm: "aes-256-gcm+rsa-oaep-sha256",
  target,
  createdAt,
  recipientFingerprint,
  wrappedKey: wrappedKey.toString("base64"),
  initializationVector: initializationVector.toString("base64"),
  authenticationTag: authenticationTag.toString("base64"),
  ciphertext: ciphertext.toString("base64"),
};

try {
  await writeFile(outputPath, `${JSON.stringify(envelope, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
    flag: "wx",
  });
  const digest = createHash("sha256")
    .update(JSON.stringify(envelope))
    .digest("hex");
  process.stdout.write(`Encrypted break-glass package created: ${outputPath}\n`);
  process.stdout.write(`Package SHA-256: ${digest}\n`);
} finally {
  encryptionKey.fill(0);
  plaintext.fill(0);
  ciphertext.fill(0);
  authenticationTag.fill(0);
  wrappedKey.fill(0);
}
