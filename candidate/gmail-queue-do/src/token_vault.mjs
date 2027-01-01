const VAULT_OBJECT_NAME = "abh-gmail-token-vault-v1";
const VAULT_AAD = new TextEncoder().encode("abh-gmail-token-vault:v1");
const MAX_ENVELOPE_BYTES = 24_000;

function vaultError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function encodeBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBase64Url(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) throw vaultError("GMAIL_VAULT_KEY_INVALID");
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
  let binary;
  try { binary = atob(base64); } catch { throw vaultError("GMAIL_VAULT_KEY_INVALID"); }
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function requireCrypto(cryptoImpl) {
  if (!cryptoImpl?.subtle?.importKey || !cryptoImpl?.subtle?.encrypt || !cryptoImpl?.subtle?.decrypt || !cryptoImpl?.getRandomValues) {
    throw vaultError("GMAIL_VAULT_CRYPTO_UNAVAILABLE");
  }
  return cryptoImpl;
}

function validateMailbox(value, expectedMailbox) {
  if (typeof value !== "string" || value.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) ||
      value.toLowerCase() !== expectedMailbox.toLowerCase()) {
    throw vaultError("GMAIL_MAILBOX_IDENTITY_MISMATCH");
  }
  return value.toLowerCase();
}

function validateRefreshToken(value) {
  if (typeof value !== "string" || value.length < 20 || value.length > 8192 || /\s/.test(value)) {
    throw vaultError("GMAIL_REFRESH_TOKEN_INVALID");
  }
}

function validateScopes(scopes) {
  if (!Array.isArray(scopes) || scopes.length < 1 || scopes.length > 10 ||
      scopes.some(scope => typeof scope !== "string" || !/^https:\/\/www\.googleapis\.com\/auth\/[A-Za-z0-9._-]+$/.test(scope))) {
    throw vaultError("GMAIL_VAULT_SCOPES_INVALID");
  }
  return [...new Set(scopes)].sort();
}

async function importVaultKey(encodedKey, cryptoApi) {
  const raw = decodeBase64Url(encodedKey);
  if (raw.byteLength !== 32) throw vaultError("GMAIL_VAULT_KEY_INVALID");
  return cryptoApi.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

function responseError(result) {
  const code = typeof result?.error === "string" && /^GMAIL_VAULT_[A-Z_]+$/.test(result.error)
    ? result.error : "GMAIL_VAULT_STORAGE_ERROR";
  return vaultError(code);
}

/**
 * Envelope-encrypts the refresh token before it leaves the Worker. The DO
 * receives ciphertext only. The AES-256-GCM key must be a Worker secret.
 */
export function createGmailTokenVault({ namespace, encryptionKey, expectedMailbox, cryptoImpl = globalThis.crypto }) {
  if (!namespace || typeof namespace.idFromName !== "function" || typeof namespace.get !== "function") {
    throw vaultError("GMAIL_VAULT_NAMESPACE_INVALID");
  }
  if (typeof expectedMailbox !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(expectedMailbox)) {
    throw vaultError("GMAIL_VAULT_EXPECTED_MAILBOX_INVALID");
  }
  const cryptoApi = requireCrypto(cryptoImpl);
  const mailbox = expectedMailbox.toLowerCase();
  const stub = namespace.get(namespace.idFromName(VAULT_OBJECT_NAME));

  async function call(path, payload = {}) {
    let response;
    try {
      response = await stub.fetch("https://gmail-token-vault.internal" + path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
    } catch {
      throw vaultError("GMAIL_VAULT_STORAGE_UNAVAILABLE");
    }
    let result;
    try { result = await response.json(); } catch { throw vaultError("GMAIL_VAULT_STORAGE_INVALID_RESPONSE"); }
    if (!response.ok) throw responseError(result);
    return result;
  }

  async function encryptRecord(record) {
    const key = await importVaultKey(encryptionKey, cryptoApi);
    const iv = cryptoApi.getRandomValues(new Uint8Array(12));
    const plaintext = new TextEncoder().encode(JSON.stringify(record));
    const encrypted = await cryptoApi.subtle.encrypt({ name: "AES-GCM", iv, additionalData: VAULT_AAD, tagLength: 128 }, key, plaintext);
    const envelope = { version: 1, algorithm: "A256GCM", iv: encodeBase64Url(iv), ciphertext: encodeBase64Url(new Uint8Array(encrypted)) };
    if (new TextEncoder().encode(JSON.stringify(envelope)).byteLength > MAX_ENVELOPE_BYTES) throw vaultError("GMAIL_VAULT_ENVELOPE_TOO_LARGE");
    return envelope;
  }

  async function decryptRecord(envelope) {
    if (!envelope || envelope.version !== 1 || envelope.algorithm !== "A256GCM" ||
        typeof envelope.iv !== "string" || typeof envelope.ciphertext !== "string" ||
        new TextEncoder().encode(JSON.stringify(envelope)).byteLength > MAX_ENVELOPE_BYTES) {
      throw vaultError("GMAIL_VAULT_ENVELOPE_INVALID");
    }
    const iv = decodeBase64Url(envelope.iv);
    const ciphertext = decodeBase64Url(envelope.ciphertext);
    if (iv.byteLength !== 12 || ciphertext.byteLength < 17 || ciphertext.byteLength > MAX_ENVELOPE_BYTES) {
      throw vaultError("GMAIL_VAULT_ENVELOPE_INVALID");
    }
    try {
      const key = await importVaultKey(encryptionKey, cryptoApi);
      const plaintext = await cryptoApi.subtle.decrypt({ name: "AES-GCM", iv, additionalData: VAULT_AAD, tagLength: 128 }, key, ciphertext);
      const record = JSON.parse(new TextDecoder().decode(plaintext));
      validateRefreshToken(record.refreshToken);
      if (record.mailbox !== mailbox || !Number.isSafeInteger(record.storedAt) || !Array.isArray(record.scopes)) {
        throw vaultError("GMAIL_VAULT_RECORD_INVALID");
      }
      return { refreshToken: record.refreshToken, mailbox: record.mailbox, scopes: validateScopes(record.scopes), storedAt: record.storedAt };
    } catch (error) {
      if (error?.code) throw error;
      throw vaultError("GMAIL_VAULT_DECRYPT_FAILED");
    }
  }

  return Object.freeze({
    async save({ refreshToken, mailboxEmail, scopes }) {
      validateRefreshToken(refreshToken);
      const verifiedMailbox = validateMailbox(mailboxEmail, mailbox);
      const normalizedScopes = validateScopes(scopes);
      const envelope = await encryptRecord({ refreshToken, mailbox: verifiedMailbox, scopes: normalizedScopes, storedAt: Date.now() });
      await call("/v1/token/put", { envelope });
      return { stored: true, mailbox: verifiedMailbox, scopes: normalizedScopes };
    },
    async load() {
      const result = await call("/v1/token/get");
      if (!result.envelope) return null;
      return decryptRecord(result.envelope);
    },
    async revokeLocal() {
      await call("/v1/token/delete");
      return { deleted: true };
    },
  });
}
