import {
  constants,
  createDecipheriv,
  createPrivateKey,
  privateDecrypt,
} from "node:crypto";
import { readFile } from "node:fs/promises";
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
    if (!process.stdin.isTTY) return rejectInput(new Error("An interactive terminal is required"));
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

const packageBytes = await readFile(resolve(required("--package")));
const envelope = JSON.parse(packageBytes.toString("utf8"));
if (envelope.version !== 2 || envelope.algorithm !== "aes-256-gcm+rsa-oaep-sha256") {
  throw new Error("Only current break-glass package format v2 can pass a drill");
}
if (!envelope.expiresAt || Date.parse(envelope.expiresAt) <= Date.now()) {
  throw new Error("Break-glass package is expired");
}
const passphrase = await readHidden("Recovery private-key passphrase: ");
const privateKey = createPrivateKey({
  key: await readFile(resolve(required("--private-key"))),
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
  if (
    credential.packageId !== envelope.packageId ||
    credential.target !== envelope.target ||
    !credential.username ||
    !credential.password
  ) {
    throw new Error("Break-glass package content is inconsistent");
  }
  process.stdout.write(
    `Break-glass drill passed without revealing the credential. Package ${envelope.packageId} is valid until ${envelope.expiresAt}.\n`,
  );
} finally {
  encryptionKey.fill(0);
  plaintext.fill(0);
  packageBytes.fill(0);
}
