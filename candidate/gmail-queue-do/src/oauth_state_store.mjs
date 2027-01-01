import { constantTimeEqual, validatePkceVerifier } from "./oauth.mjs";

const STATE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const BINDING_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const DEFAULT_TTL_SECONDS = 600;
const MAX_BODY_BYTES = 26_000;
const CLEANUP_CURSOR_KEY = "oauth-state-cleanup-cursor:v1";
const CLEANUP_BATCH_SIZE = 100;
const START_QUOTA_KEY = "oauth-start-quota:v1";
const START_QUOTA_WINDOW_MS = 15 * 60 * 1000;
const START_QUOTA_MAX = 5;

function storeError(code) { const error = new Error(code); error.code = code; return error; }
function validState(state) {
  if (typeof state !== "string" || !STATE_PATTERN.test(state)) throw storeError("OAUTH_STATE_INVALID");
  return state;
}
function validBindingHash(value) {
  if (typeof value !== "string" || !BINDING_PATTERN.test(value)) throw storeError("OAUTH_BROWSER_BINDING_INVALID");
  return value;
}
function bodyEnvelope(body) {
  const envelope = body?.envelope;
  if (!envelope || envelope.version !== 1 || envelope.algorithm !== "A256GCM" ||
      typeof envelope.iv !== "string" || !/^[A-Za-z0-9_-]{16}$/.test(envelope.iv) ||
      typeof envelope.ciphertext !== "string" || !/^[A-Za-z0-9_-]{24,32000}$/.test(envelope.ciphertext)) {
    throw storeError("GMAIL_VAULT_ENVELOPE_INVALID");
  }
  if (new TextEncoder().encode(JSON.stringify(envelope)).byteLength > 24000) throw storeError("GMAIL_VAULT_ENVELOPE_TOO_LARGE");
  return envelope;
}
async function cleanupExpiredStates(storage, now = Date.now()) {
  if (typeof storage.list !== "function") throw storeError("OAUTH_STATE_CLEANUP_UNAVAILABLE");
  const cursor = await storage.get(CLEANUP_CURSOR_KEY);
  const options = { prefix: "oauth-state:", limit: CLEANUP_BATCH_SIZE };
  if (typeof cursor === "string" && cursor.startsWith("oauth-state:")) options.startAfter = cursor;
  const page = await storage.list(options);
  const entries = [...page.entries()];
  for (const [key, value] of entries) {
    if (!value || !Number.isSafeInteger(value.expiresAt) || value.expiresAt <= now) await storage.delete(key);
  }
  if (entries.length === CLEANUP_BATCH_SIZE) await storage.put(CLEANUP_CURSOR_KEY, entries[entries.length - 1][0]);
  else await storage.delete(CLEANUP_CURSOR_KEY);
  return entries.length;
}
function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
}
async function boundedJson(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (Number.isFinite(length) && length > MAX_BODY_BYTES) throw storeError("OAUTH_STATE_BODY_TOO_LARGE");
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > MAX_BODY_BYTES) throw storeError("OAUTH_STATE_BODY_TOO_LARGE");
  try {
    const value = JSON.parse(text);
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
    return value;
  } catch { throw storeError("OAUTH_STATE_BODY_INVALID"); }
}

/** Private Durable Object. Never expose this class through a public route. */
export class GmailOAuthStateDurableObject {
  constructor(ctx) { this.ctx = ctx; }
  async fetch(request) {
    if (request.method !== "POST") return jsonResponse({ error: "METHOD_NOT_ALLOWED" }, 405);
    const url = new URL(request.url);
    if (!["/v1/create", "/v1/consume", "/v1/start/quota", "/v1/token/put", "/v1/token/get", "/v1/token/delete"].includes(url.pathname)) return jsonResponse({ error: "NOT_FOUND" }, 404);
    try {
      if (url.pathname.startsWith("/v1/token/")) {
        const tokenKey = "gmail-refresh-token:v1";
        if (url.pathname === "/v1/token/put") {
          const envelope = bodyEnvelope(await boundedJson(request));
          await this.ctx.storage.transaction(transaction => transaction.put(tokenKey, envelope));
          return jsonResponse({ ok: true }, 201);
        }
        await boundedJson(request);
        if (url.pathname === "/v1/token/get") return jsonResponse({ envelope: (await this.ctx.storage.get(tokenKey)) ?? null });
        await this.ctx.storage.delete(tokenKey);
        return jsonResponse({ ok: true });
      }
      const body = await boundedJson(request);
      if (url.pathname === "/v1/start/quota") {
        const now = Date.now();
        const allowed = await this.ctx.storage.transaction(async transaction => {
          const current = await transaction.get(START_QUOTA_KEY);
          if (!current || !Number.isSafeInteger(current.windowStartedAt) ||
              now >= current.windowStartedAt + START_QUOTA_WINDOW_MS) {
            await transaction.put(START_QUOTA_KEY, { windowStartedAt: now, count: 1 });
            return true;
          }
          if (!Number.isInteger(current.count) || current.count >= START_QUOTA_MAX) return false;
          await transaction.put(START_QUOTA_KEY, { windowStartedAt: current.windowStartedAt, count: current.count + 1 });
          return true;
        });
        if (!allowed) throw storeError("OAUTH_STATE_RATE_LIMITED");
        return jsonResponse({ ok: true, limit: START_QUOTA_MAX, windowSeconds: START_QUOTA_WINDOW_MS / 1000 });
      }
      const state = validState(body.state);
      const key = "oauth-state:" + state;
      if (url.pathname === "/v1/create") {
        const verifier = validatePkceVerifier(body.verifier);
        const bindingHash = validBindingHash(body.bindingHash);
        const ttlSeconds = body.ttlSeconds === undefined ? DEFAULT_TTL_SECONDS : body.ttlSeconds;
        if (!Number.isInteger(ttlSeconds) || ttlSeconds < 60 || ttlSeconds > 900) throw storeError("OAUTH_STATE_TTL_INVALID");
        await cleanupExpiredStates(this.ctx.storage);
        const createdAt = Date.now();
        const created = await this.ctx.storage.transaction(async transaction => {
          if (await transaction.get(key) !== undefined) return false;
          await transaction.put(key, { verifier, bindingHash, createdAt, expiresAt: createdAt + ttlSeconds * 1000 });
          return true;
        });
        if (!created) throw storeError("OAUTH_STATE_COLLISION");
        return jsonResponse({ ok: true }, 201);
      }
      const bindingHash = validBindingHash(body.bindingHash);
      await cleanupExpiredStates(this.ctx.storage);
      const record = await this.ctx.storage.transaction(async transaction => {
        const value = await transaction.get(key);
        if (value === undefined) return undefined;
        await transaction.delete(key);
        return value;
      });
      if (!record || typeof record.verifier !== "string") throw storeError("OAUTH_STATE_NOT_FOUND");
      if (!Number.isSafeInteger(record.expiresAt) || record.expiresAt <= Date.now()) throw storeError("OAUTH_STATE_EXPIRED");
      if (!constantTimeEqual(record.bindingHash, bindingHash)) throw storeError("OAUTH_BROWSER_BINDING_MISMATCH");
      validatePkceVerifier(record.verifier);
      return jsonResponse({ verifier: record.verifier, createdAt: record.createdAt });
    } catch (error) {
      const code = typeof error?.code === "string" ? error.code : "OAUTH_STATE_STORE_ERROR";
      const status = code === "OAUTH_STATE_NOT_FOUND" ? 404 : code === "OAUTH_STATE_COLLISION" ? 409 : code === "OAUTH_STATE_RATE_LIMITED" ? 429 : 400;
      return jsonResponse({ error: code }, status);
    }
  }
}

/** Client for the private Durable Object binding. */
export function createOAuthStateStore({ namespace, ttlSeconds = DEFAULT_TTL_SECONDS }) {
  if (!namespace || typeof namespace.idFromName !== "function" || typeof namespace.get !== "function") throw storeError("OAUTH_STATE_NAMESPACE_INVALID");
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 60 || ttlSeconds > 900) throw storeError("OAUTH_STATE_TTL_INVALID");
  const stub = namespace.get(namespace.idFromName("abh-gmail-oauth-state-v1"));
  async function call(path, payload) {
    let response;
    try {
      response = await stub.fetch("https://oauth-state.internal" + path, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload),
      });
    } catch { throw storeError("OAUTH_STATE_STORE_UNAVAILABLE"); }
    let result;
    try { result = await response.json(); } catch { throw storeError("OAUTH_STATE_STORE_INVALID_RESPONSE"); }
    if (!response.ok) {
      const code = typeof result?.error === "string" && /^(?:OAUTH_STATE_|OAUTH_BROWSER_BINDING_)[A-Z_]+$/.test(result.error)
        ? result.error : "OAUTH_STATE_STORE_ERROR";
      throw storeError(code);
    }
    return result;
  }
  return Object.freeze({
    async consumeStartQuota() {
      return call("/v1/start/quota", {});
    },
    async create({ state, verifier, bindingHash }) {
      validState(state); validatePkceVerifier(verifier); validBindingHash(bindingHash);
      await call("/v1/create", { state, verifier, bindingHash, ttlSeconds });
    },
    async consume(state, bindingHash) {
      validState(state); validBindingHash(bindingHash);
      const result = await call("/v1/consume", { state, bindingHash });
      validatePkceVerifier(result.verifier);
      if (!Number.isSafeInteger(result.createdAt)) throw storeError("OAUTH_STATE_STORE_INVALID_RESPONSE");
      return { verifier: result.verifier, createdAt: result.createdAt };
    },
  });
}
