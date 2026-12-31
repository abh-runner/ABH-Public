import { createHmac, timingSafeEqual } from "node:crypto";

const VERSION = 1;
const MAX_ENVELOPE_BYTES = 32 * 1024;
const MAX_TTL_MS = 2 * 60 * 1000;
const MAX_FUTURE_SKEW_MS = 30 * 1000;
const ID_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const ACTIONS = new Set(["PING", "READ_METADATA", "CREATE_DRAFT"]);

function fail(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function canonicalize(value, depth = 0) {
  if (depth > 12) throw fail("BRIDGE_JSON_DEPTH_INVALID");
  if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw fail("BRIDGE_JSON_NUMBER_INVALID");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(item => canonicalize(item, depth + 1)).join(",") + "]";
  if (!value || typeof value !== "object" || Object.getPrototypeOf(value) !== Object.prototype) {
    throw fail("BRIDGE_JSON_VALUE_INVALID");
  }
  const keys = Object.keys(value).sort();
  if (keys.some(key => key === "__proto__" || key === "constructor" || key === "prototype")) {
    throw fail("BRIDGE_JSON_KEY_INVALID");
  }
  return "{" + keys.map(key => JSON.stringify(key) + ":" + canonicalize(value[key], depth + 1)).join(",") + "}";
}

function validatePayload(action, payload) {
  const keys = Object.keys(payload);
  const allow = action === "PING" ? []
    : action === "READ_METADATA" ? ["maxResults"]
    : action === "CREATE_DRAFT" ? ["to", "subject", "body"] : null;
  if (!allow || keys.some(key => !allow.includes(key))) throw fail("BRIDGE_PAYLOAD_FIELDS_INVALID");
  if (action === "READ_METADATA" && payload.maxResults !== undefined &&
      (!Number.isInteger(payload.maxResults) || payload.maxResults < 1 || payload.maxResults > 25)) {
    throw fail("BRIDGE_PAYLOAD_INVALID");
  }
  if (action === "CREATE_DRAFT") {
    if (typeof payload.to !== "string" || payload.to.length > 254 ||
        !/^[A-Za-z0-9.!#$%&'*+=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/.test(payload.to) ||
        typeof payload.subject !== "string" || !payload.subject.trim() || payload.subject.length > 200 ||
        /[\r\n\x00-\x1f\x7f]/.test(payload.subject) ||
        typeof payload.body !== "string" || Buffer.byteLength(payload.body, "utf8") > 16 * 1024 ||
        payload.body.includes("\u0000")) throw fail("BRIDGE_PAYLOAD_INVALID");
  }
}

function unsignedEnvelope(envelope) {
  const { signature, ...unsigned } = envelope;
  return unsigned;
}

function mac(secret, value) {
  return createHmac("sha256", secret).update(canonicalize(value), "utf8").digest();
}

export function signBridgeEnvelope(fields, secret) {
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < 32) {
    throw fail("BRIDGE_SECRET_INVALID");
  }
  const envelope = { ...fields, v: VERSION };
  const signature = mac(secret, envelope).toString("base64url");
  return Object.freeze({ ...envelope, signature });
}

/**
 * Verify a signed command envelope before any Gmail operation.
 * replayStore.claim() MUST be atomic across concurrent invocations and must
 * reject either a previously seen nonce or requestId until expiresAtMs.
 */
export async function verifyBridgeEnvelope(envelope, {
  secret,
  expectedIssuer = "abh",
  expectedAudience = "abh-gmail-bridge",
  nowMs = Date.now(),
  replayStore,
} = {}) {
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < 32) throw fail("BRIDGE_SECRET_INVALID");
  if (!replayStore || typeof replayStore.claim !== "function") throw fail("BRIDGE_REPLAY_STORE_UNAVAILABLE");
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) throw fail("BRIDGE_ENVELOPE_INVALID");
  if (Buffer.byteLength(JSON.stringify(envelope), "utf8") > MAX_ENVELOPE_BYTES) throw fail("BRIDGE_ENVELOPE_TOO_LARGE");
  const expectedKeys = ["v", "issuer", "audience", "requestId", "nonce", "issuedAtMs", "expiresAtMs", "action", "payload", "signature"];
  if (Object.keys(envelope).some(key => !expectedKeys.includes(key)) ||
      expectedKeys.some(key => !Object.hasOwn(envelope, key))) throw fail("BRIDGE_ENVELOPE_FIELDS_INVALID");
  const { signature } = envelope;
  if (typeof signature !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(signature)) throw fail("BRIDGE_SIGNATURE_INVALID");

  const unsigned = unsignedEnvelope(envelope);
  const expected = mac(secret, unsigned);
  let supplied;
  try { supplied = Buffer.from(signature, "base64url"); } catch { throw fail("BRIDGE_SIGNATURE_INVALID"); }
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) throw fail("BRIDGE_SIGNATURE_INVALID");

  if (envelope.v !== VERSION) throw fail("BRIDGE_VERSION_UNSUPPORTED");
  if (envelope.issuer !== expectedIssuer || envelope.audience !== expectedAudience) throw fail("BRIDGE_PEER_INVALID");
  if (typeof envelope.requestId !== "string" || !ID_PATTERN.test(envelope.requestId) ||
      typeof envelope.nonce !== "string" || !ID_PATTERN.test(envelope.nonce)) throw fail("BRIDGE_ID_INVALID");
  if (!Number.isSafeInteger(envelope.issuedAtMs) || !Number.isSafeInteger(envelope.expiresAtMs)) {
    throw fail("BRIDGE_TIME_INVALID");
  }
  if (envelope.issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS ||
      envelope.expiresAtMs <= nowMs ||
      envelope.expiresAtMs <= envelope.issuedAtMs ||
      envelope.expiresAtMs - envelope.issuedAtMs > MAX_TTL_MS) throw fail("BRIDGE_TIME_WINDOW_INVALID");
  if (!ACTIONS.has(envelope.action)) throw fail("BRIDGE_ACTION_NOT_ALLOWED");
  if (!envelope.payload || typeof envelope.payload !== "object" || Array.isArray(envelope.payload)) {
    throw fail("BRIDGE_PAYLOAD_INVALID");
  }
  canonicalize(envelope.payload);
  validatePayload(envelope.action, envelope.payload);

  const claimed = await replayStore.claim({
    nonce: envelope.nonce,
    requestId: envelope.requestId,
    expiresAtMs: envelope.expiresAtMs,
  });
  if (claimed !== true) throw fail("BRIDGE_REPLAY_DETECTED");

  return Object.freeze({
    requestId: envelope.requestId,
    action: envelope.action,
    payload: envelope.payload,
    expiresAtMs: envelope.expiresAtMs,
  });
}


const POLL_DOMAIN = "ABH-GMAIL-POLL-V1\n";
const POLL_ISSUER = "abh-gmail-bridge";
const POLL_AUDIENCE = "abh-command-queue";
const POLL_CLIENT = "project-gmail-bridge";

export function signPollRequest(fields, secret) {
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < 32) throw fail("BRIDGE_SECRET_INVALID");
  const request = { ...fields, v: VERSION, type: "POLL", issuer: POLL_ISSUER, audience: POLL_AUDIENCE, clientId: POLL_CLIENT };
  const signature = createHmac("sha256", secret).update(POLL_DOMAIN + canonicalize(request), "utf8").digest("base64url");
  return Object.freeze({ ...request, signature });
}

export async function verifyPollRequest(request, {
  secret,
  nowMs = Date.now(),
  replayStore,
} = {}) {
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < 32) throw fail("BRIDGE_SECRET_INVALID");
  if (!request || typeof request !== "object" || Array.isArray(request)) throw fail("BRIDGE_POLL_INVALID");
  if (Buffer.byteLength(JSON.stringify(request), "utf8") > 4096) throw fail("BRIDGE_POLL_TOO_LARGE");
  const keys = ["v", "type", "issuer", "audience", "clientId", "requestId", "nonce", "issuedAtMs", "expiresAtMs", "signature"];
  if (Object.keys(request).some(k => !keys.includes(k)) || keys.some(k => !Object.hasOwn(request, k))) throw fail("BRIDGE_POLL_FIELDS_INVALID");
  if (request.v !== VERSION || request.type !== "POLL" || request.issuer !== POLL_ISSUER ||
      request.audience !== POLL_AUDIENCE || request.clientId !== POLL_CLIENT) throw fail("BRIDGE_POLL_PEER_INVALID");
  if (typeof request.signature !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(request.signature)) throw fail("BRIDGE_POLL_SIGNATURE_INVALID");
  const unsigned = Object.fromEntries(keys.filter(k => k !== "signature").map(k => [k, request[k]]));
  const expected = createHmac("sha256", secret).update(POLL_DOMAIN + canonicalize(unsigned), "utf8").digest();
  const supplied = Buffer.from(request.signature, "base64url");
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) throw fail("BRIDGE_POLL_SIGNATURE_INVALID");
  if (!ID_PATTERN.test(request.requestId || "") || !ID_PATTERN.test(request.nonce || "") ||
      !Number.isSafeInteger(request.issuedAtMs) || !Number.isSafeInteger(request.expiresAtMs) ||
      request.issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS || request.expiresAtMs <= nowMs ||
      request.expiresAtMs <= request.issuedAtMs || request.expiresAtMs - request.issuedAtMs > MAX_TTL_MS) {
    throw fail("BRIDGE_POLL_TIME_INVALID");
  }
  if (!replayStore || typeof replayStore.claim !== "function") throw fail("BRIDGE_REPLAY_STORE_UNAVAILABLE");
  const claimed = await replayStore.claim({ nonce: request.nonce, requestId: request.requestId, expiresAtMs: request.expiresAtMs });
  if (claimed !== true) throw fail("BRIDGE_REPLAY_DETECTED");
  return Object.freeze({ requestId: request.requestId, clientId: request.clientId, expiresAtMs: request.expiresAtMs });
}

export const BRIDGE_PROTOCOL_LIMITS = Object.freeze({
  maxEnvelopeBytes: MAX_ENVELOPE_BYTES,
  maxTtlMs: MAX_TTL_MS,
  maxFutureSkewMs: MAX_FUTURE_SKEW_MS,
  allowedActions: Object.freeze([...ACTIONS]),
});
