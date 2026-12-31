import { createHmac, timingSafeEqual } from "node:crypto";

const VERSION = 1;
const DOMAIN_COMMAND = "ABH-GMAIL-COMMAND-V1\n";
const DOMAIN_ACK = "ABH-GMAIL-ACK-V1\n";
const DOMAIN_BATCH = "ABH-GMAIL-BATCH-V1\n";
const ID = /^[A-Za-z0-9_-]{16,128}$/;
const MAX_COMMAND_BYTES = 16 * 1024;
const MAX_RESULT_BYTES = 4 * 1024;
const MAX_BATCH = 5;
const MAX_LEASE_MS = 5 * 60 * 1000;

function fail(code) { const e = new Error(code); e.code = code; throw e; }
function canonical(value, depth = 0) {
  if (depth > 12) fail("QUEUE_JSON_DEPTH_INVALID");
  if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number" && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(v => canonical(v, depth + 1)).join(",") + "]";
  if (!value || typeof value !== "object" || Object.getPrototypeOf(value) !== Object.prototype) fail("QUEUE_JSON_INVALID");
  const keys = Object.keys(value).sort();
  if (keys.some(k => ["__proto__", "constructor", "prototype"].includes(k))) fail("QUEUE_JSON_KEY_INVALID");
  return "{" + keys.map(k => JSON.stringify(k) + ":" + canonical(value[k], depth + 1)).join(",") + "}";
}
function sign(domain, value, secret) {
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < 32) fail("QUEUE_SECRET_INVALID");
  return createHmac("sha256", secret).update(domain + canonical(value), "utf8").digest("base64url");
}
function verifySignature(domain, value, secret, signature) {
  if (typeof signature !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(signature)) fail("QUEUE_SIGNATURE_INVALID");
  const expected = Buffer.from(sign(domain, value, secret), "base64url");
  const supplied = Buffer.from(signature, "base64url");
  if (expected.length !== supplied.length || !timingSafeEqual(expected, supplied)) fail("QUEUE_SIGNATURE_INVALID");
}
function id(value) { return typeof value === "string" && ID.test(value); }
function plainBounded(value, maxBytes) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  try { return Buffer.byteLength(canonical(value), "utf8") <= maxBytes; } catch { return false; }
}

export function signLeasedCommand(fields, secret) {
  const command = { ...fields, v: VERSION };
  return Object.freeze({ ...command, signature: sign(DOMAIN_COMMAND, command, secret) });
}

export function verifyLeasedCommand(command, { secret, nowMs = Date.now(), expectedClientId = "project-gmail-bridge" } = {}) {
  if (!command || typeof command !== "object" || Array.isArray(command)) fail("QUEUE_COMMAND_INVALID");
  const keys = ["v","commandId","clientId","action","payload","leaseId","leaseExpiresAtMs","attempt","issuedAtMs","signature"];
  if (Object.keys(command).some(k => !keys.includes(k)) || keys.some(k => !Object.hasOwn(command,k))) fail("QUEUE_COMMAND_FIELDS_INVALID");
  const { signature, ...unsigned } = command;
  verifySignature(DOMAIN_COMMAND, unsigned, secret, signature);
  if (command.v !== VERSION || !id(command.commandId) || !id(command.leaseId) ||
      command.clientId !== expectedClientId || !["PING","READ_METADATA","CREATE_DRAFT"].includes(command.action)) fail("QUEUE_COMMAND_IDENTITY_INVALID");
  if (!Number.isSafeInteger(command.issuedAtMs) || !Number.isSafeInteger(command.leaseExpiresAtMs) ||
      command.issuedAtMs > nowMs + 30000 || command.leaseExpiresAtMs <= nowMs ||
      command.leaseExpiresAtMs <= command.issuedAtMs || command.leaseExpiresAtMs - command.issuedAtMs > MAX_LEASE_MS) fail("QUEUE_LEASE_INVALID");
  if (!Number.isInteger(command.attempt) || command.attempt < 1 || command.attempt > 5) fail("QUEUE_ATTEMPT_INVALID");
  if (!plainBounded(command.payload, MAX_COMMAND_BYTES)) fail("QUEUE_PAYLOAD_INVALID");
  return Object.freeze({ commandId: command.commandId, leaseId: command.leaseId, action: command.action, payload: command.payload, attempt: command.attempt, leaseExpiresAtMs: command.leaseExpiresAtMs });
}

export function signAcknowledgement(fields, secret) {
  const ack = { ...fields, v: VERSION };
  return Object.freeze({ ...ack, signature: sign(DOMAIN_ACK, ack, secret) });
}

export async function verifyAcknowledgement(ack, { secret, nowMs = Date.now(), idempotencyStore } = {}) {
  if (!ack || typeof ack !== "object" || Array.isArray(ack)) fail("QUEUE_ACK_INVALID");
  const keys = ["v","ackId","commandId","leaseId","clientId","status","issuedAtMs","result","signature"];
  if (Object.keys(ack).some(k => !keys.includes(k)) || keys.some(k => !Object.hasOwn(ack,k))) fail("QUEUE_ACK_FIELDS_INVALID");
  const { signature, ...unsigned } = ack;
  verifySignature(DOMAIN_ACK, unsigned, secret, signature);
  if (ack.v !== VERSION || !id(ack.ackId) || !id(ack.commandId) || !id(ack.leaseId) ||
      ack.clientId !== "project-gmail-bridge" ||
      !["completed","retryable_failure","permanent_failure"].includes(ack.status)) fail("QUEUE_ACK_IDENTITY_INVALID");
  if (!Number.isSafeInteger(ack.issuedAtMs) || ack.issuedAtMs > nowMs + 30000 || nowMs - ack.issuedAtMs > 2 * 60 * 1000) fail("QUEUE_ACK_TIME_INVALID");
  if (!plainBounded(ack.result, MAX_RESULT_BYTES)) fail("QUEUE_ACK_RESULT_INVALID");
  if (!idempotencyStore || typeof idempotencyStore.record !== "function") fail("QUEUE_ACK_STORE_UNAVAILABLE");
  const outcome = await idempotencyStore.record({ ackId: ack.ackId, commandId: ack.commandId, leaseId: ack.leaseId, status: ack.status, fingerprint: sign(DOMAIN_ACK, unsigned, secret) });
  if (!outcome || !["accepted","duplicate"].includes(outcome.kind)) fail("QUEUE_ACK_CONFLICT");
  return Object.freeze({ ...outcome, commandId: ack.commandId, status: ack.status });
}

export const QUEUE_PROTOCOL_LIMITS = Object.freeze({ maxBatch: MAX_BATCH, maxCommandBytes: MAX_COMMAND_BYTES, maxResultBytes: MAX_RESULT_BYTES, maxLeaseMs: MAX_LEASE_MS, maxAttempts: 5 });


/**
 * Sign the complete bounded poll response. Every command remains independently
 * signed; the outer signature binds ordering, count, and the exact command set
 * to the authenticated poll request.
 */
export function signBatchResponse(fields, secret) {
  const response = { ...fields, v: VERSION };
  return Object.freeze({ ...response, signature: sign(DOMAIN_BATCH, response, secret) });
}

export function verifyBatchResponse(response, {
  secret,
  nowMs = Date.now(),
  expectedRequestId,
  expectedClientId = "project-gmail-bridge",
} = {}) {
  if (!response || typeof response !== "object" || Array.isArray(response)) fail("QUEUE_BATCH_INVALID");
  const keys = ["v", "requestId", "clientId", "issuedAtMs", "commands", "signature"];
  if (Object.keys(response).some(k => !keys.includes(k)) || keys.some(k => !Object.hasOwn(response, k))) {
    fail("QUEUE_BATCH_FIELDS_INVALID");
  }
  const { signature, ...unsigned } = response;
  verifySignature(DOMAIN_BATCH, unsigned, secret, signature);
  if (response.v !== VERSION || !id(response.requestId) ||
      (expectedRequestId !== undefined && response.requestId !== expectedRequestId) ||
      response.clientId !== expectedClientId) fail("QUEUE_BATCH_PEER_INVALID");
  if (!Number.isSafeInteger(response.issuedAtMs) ||
      response.issuedAtMs > nowMs + 30000 || nowMs - response.issuedAtMs > 2 * 60 * 1000) {
    fail("QUEUE_BATCH_TIME_INVALID");
  }
  if (!Array.isArray(response.commands) || response.commands.length > MAX_BATCH) fail("QUEUE_BATCH_SIZE_INVALID");
  const commandIds = new Set();
  const leaseIds = new Set();
  const commands = response.commands.map(command => {
    const verified = verifyLeasedCommand(command, { secret, nowMs, expectedClientId });
    if (commandIds.has(verified.commandId) || leaseIds.has(verified.leaseId)) fail("QUEUE_BATCH_DUPLICATE_COMMAND");
    commandIds.add(verified.commandId);
    leaseIds.add(verified.leaseId);
    return verified;
  });
  return Object.freeze({ requestId: response.requestId, clientId: response.clientId, commands: Object.freeze(commands) });
}
