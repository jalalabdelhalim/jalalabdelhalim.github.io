// Encrypts / decrypts admin/vault.json, the password-locked data behind admin.html.
//
//   VAULT_USER=jalal VAULT_PASS='...' node tools/vault.mjs encrypt path/to/plain.json
//   VAULT_USER=jalal VAULT_PASS='...' node tools/vault.mjs decrypt > plain.json
//
// Never commit the plaintext file. Uses the same AES-GCM + PBKDF2 scheme as admin.html.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const VAULT = fileURLToPath(new URL("../admin/vault.json", import.meta.url));
const ITERATIONS = 600000;
const { subtle } = globalThis.crypto;
const b64 = (buf) => Buffer.from(buf).toString("base64");
const unb64 = (s) => new Uint8Array(Buffer.from(s, "base64"));

const deriveKey = async (user, pass, salt, iterations) => {
    const material = await subtle.importKey("raw", new TextEncoder().encode(user.trim().toLowerCase() + ":" + pass), "PBKDF2", false, ["deriveKey"]);
    return subtle.deriveKey({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
};

const [cmd, file] = process.argv.slice(2);
const { VAULT_USER: user, VAULT_PASS: pass } = process.env;
if (!user || !pass || !["encrypt", "decrypt"].includes(cmd)) {
    console.error("usage: VAULT_USER=... VAULT_PASS=... node tools/vault.mjs encrypt <plain.json> | decrypt");
    process.exit(1);
}

if (cmd === "encrypt") {
    const plain = readFileSync(file, "utf8");
    JSON.parse(plain); // fail early on invalid JSON
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(user, pass, salt, ITERATIONS);
    const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plain));
    writeFileSync(VAULT, JSON.stringify({ v: 1, iter: ITERATIONS, salt: b64(salt), iv: b64(iv), ct: b64(ct) }) + "\n");
    console.error("wrote " + VAULT);
} else {
    const vault = JSON.parse(readFileSync(VAULT, "utf8"));
    const key = await deriveKey(user, pass, unb64(vault.salt), vault.iter);
    const pt = await subtle.decrypt({ name: "AES-GCM", iv: unb64(vault.iv) }, key, unb64(vault.ct));
    process.stdout.write(new TextDecoder().decode(pt));
}
