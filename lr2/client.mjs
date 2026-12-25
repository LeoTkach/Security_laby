#!/usr/bin/env node
// ЛР №2 (клієнт): Node.js + вбудований модуль crypto (OpenSSL), RSA-2048.
import crypto from "node:crypto";

const SERVER = process.env.SERVER_URL || "http://127.0.0.1:5052";

async function authenticate(login, password) {
  // 1. Генерація клієнтської пари RSA-2048
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  // 2. Отримання публічного ключа сервера (Python)
  const pkResp = await fetch(`${SERVER}/api/pubkey`).then((r) => r.json());
  console.log(`Server: ${pkResp.server_stack}, ${pkResp.algorithm}, ${pkResp.key_size_bits} bit`);

  // 3. Шифрування логіна і пароля ключем сервера (OAEP + SHA-256)
  const payload = Buffer.from(JSON.stringify({ login, password }), "utf8");
  const encryptedReq = crypto.publicEncrypt(
    {
      key: pkResp.public_key,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    payload
  );
  console.log(`Encrypted request (${encryptedReq.length} B): ${encryptedReq.toString("base64").slice(0, 64)}...`);

  // 4. Відправка зашифрованого запиту + власного публічного ключа
  const authResp = await fetch(`${SERVER}/api/auth`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ciphertext: encryptedReq.toString("base64"),
      client_public_key: publicKey,
    }),
  }).then((r) => r.json());

  const encReply = Buffer.from(authResp.ciphertext, "base64");
  console.log(`Encrypted reply (${encReply.length} B):   ${authResp.ciphertext.slice(0, 64)}...`);

  // 5. Розшифрування відповіді сервера власним закритим ключем
  const decrypted = crypto.privateDecrypt(
    {
      key: privateKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    encReply
  );
  console.log("Decrypted reply:", decrypted.toString("utf8"));
}

console.log("=== Valid login ===");
await authenticate("leonid", "19082004");
console.log("\n=== Invalid password ===");
await authenticate("leonid", "wrong_pass");
