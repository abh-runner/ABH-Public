const VERSION = 1;
const POLL_DOMAIN = "ABH-GMAIL-POLL-V1\n";
const ACK_DOMAIN = "ABH-GMAIL-ACK-V1\n";
const COMMAND_DOMAIN = "ABH-GMAIL-COMMAND-V1\n";
const BATCH_DOMAIN = "ABH-GMAIL-BATCH-V1\n";
const ID_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const MAX_TTL_MS = 2 * 60 * 1000;
const MAX_FUTURE_SKEW_MS = 30 * 1000;
const MAX_POLL_BYTES = 4096;
const MAX_ACK_RESULT_BYTES = 4 * 1024;
const MAX_COMMAND_BYTES = 16 * 1024;
const MAX_BATCH = 5;
const MAX_LEASE_MS = 5 * 60 * 1000;
const POLL_ISSUER = "abh-gmail-bridge";
const POLL_AUDIENCE = "abh-command-queue";
const CLIENT_ID = "project-gmail-bridge";
const ENQUEUE_DOMAIN = "ABH-GMAIL-ENQUEUE-V1\n";
const OWNER_APPROVAL_DOMAIN = "ABH-GMAIL-DRAFT-APPROVAL-V1\n";
const ENQUEUE_ISSUER = "abh-enqueue-producer";
const ENQUEUE_AUDIENCE = "abh-command-queue";
const ENQUEUE_CLIENT_ID = "abh-command-producer";
const MAX_ENQUEUE_BYTES = 24 * 1024;

function fail(code) { const error = new Error(code); error.code = code; throw error; }
function utf8(value) { return new TextEncoder().encode(value); }
export function canonicalize(value, depth = 0) {
  if (depth > 12) fail("BRIDGE_JSON_DEPTH_INVALID");
  if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) fail("BRIDGE_JSON_NUMBER_INVALID");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(item => canonicalize(item, depth + 1)).join(",") + "]";
  if (!value || typeof value !== "object" || Object.getPrototypeOf(value) !== Object.prototype) fail("BRIDGE_JSON_VALUE_INVALID");
  const keys = Object.keys(value).sort();
  if (keys.some(key => ["__proto__", "constructor", "prototype"].includes(key))) fail("BRIDGE_JSON_KEY_INVALID");
  return "{" + keys.map(key => JSON.stringify(key) + ":" + canonicalize(value[key], depth + 1)).join(",") + "}";
}
function checkSecret(secret) {
  if (typeof secret !== "string" || utf8(secret).byteLength < 32) fail("BRIDGE_SECRET_INVALID");
}
function encodeBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function decodeBase64Url(value) {
  if (typeof value !== "string" || !SIGNATURE_PATTERN.test(value)) fail("BRIDGE_SIGNATURE_INVALID");
  let binary;
  try { binary = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "="); }
  catch { fail("BRIDGE_SIGNATURE_INVALID"); }
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}
async function importHmacKey(secret, cryptoImpl) {
  checkSecret(secret);
  if (!cryptoImpl?.subtle?.importKey || !cryptoImpl?.subtle?.sign || !cryptoImpl?.subtle?.verify) fail("BRIDGE_CRYPTO_UNAVAILABLE");
  return cryptoImpl.subtle.importKey("raw", utf8(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function signature(domain, value, secret, cryptoImpl) {
  const key = await importHmacKey(secret, cryptoImpl);
  return encodeBase64Url(new Uint8Array(await cryptoImpl.subtle.sign("HMAC", key, utf8(domain + canonicalize(value)))));
}
async function verifySignature(domain, value, secret, supplied, cryptoImpl) {
  if (typeof supplied !== "string" || !SIGNATURE_PATTERN.test(supplied)) fail("BRIDGE_SIGNATURE_INVALID");
  const key = await importHmacKey(secret, cryptoImpl);
  let valid = false;
  try { valid = await cryptoImpl.subtle.verify("HMAC", key, decodeBase64Url(supplied), utf8(domain + canonicalize(value))); }
  catch { valid = false; }
  if (!valid) fail("BRIDGE_SIGNATURE_INVALID");
  return encodeBase64Url(new Uint8Array(await cryptoImpl.subtle.sign("HMAC", key, utf8(domain + canonicalize(value)))));
}
function exactKeys(value, keys, code) {
  if (Object.keys(value).some(key => !keys.includes(key)) || keys.some(key => !Object.hasOwn(value, key))) fail(code);
}
function validId(value) { return typeof value === "string" && ID_PATTERN.test(value); }
function boundedPlainObject(value, maxBytes) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  try { return utf8(canonicalize(value)).byteLength <= maxBytes; } catch { return false; }
}

export async function signPollRequest(fields, secret, { cryptoImpl = globalThis.crypto } = {}) {
  const request = { ...fields, v: VERSION, type: "POLL", issuer: POLL_ISSUER, audience: POLL_AUDIENCE, clientId: CLIENT_ID };
  return Object.freeze({ ...request, signature: await signature(POLL_DOMAIN, request, secret, cryptoImpl) });
}

export async function verifyPollRequest(request, { secret, nowMs = Date.now(), replayStore, cryptoImpl = globalThis.crypto } = {}) {
  checkSecret(secret);
  if (!request || typeof request !== "object" || Array.isArray(request)) fail("BRIDGE_POLL_INVALID");
  if (utf8(JSON.stringify(request)).byteLength > MAX_POLL_BYTES) fail("BRIDGE_POLL_TOO_LARGE");
  const keys = ["v", "type", "issuer", "audience", "clientId", "requestId", "nonce", "issuedAtMs", "expiresAtMs", "signature"];
  exactKeys(request, keys, "BRIDGE_POLL_FIELDS_INVALID");
  if (request.v !== VERSION || request.type !== "POLL" || request.issuer !== POLL_ISSUER || request.audience !== POLL_AUDIENCE || request.clientId !== CLIENT_ID) fail("BRIDGE_POLL_PEER_INVALID");
  const { signature: supplied, ...unsigned } = request;
  const fingerprint = await verifySignature(POLL_DOMAIN, unsigned, secret, supplied, cryptoImpl);
  if (!validId(request.requestId) || !validId(request.nonce) || !Number.isSafeInteger(request.issuedAtMs) || !Number.isSafeInteger(request.expiresAtMs) || request.issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS || request.expiresAtMs <= nowMs || request.expiresAtMs <= request.issuedAtMs || request.expiresAtMs - request.issuedAtMs > MAX_TTL_MS) fail("BRIDGE_POLL_TIME_INVALID");
  if (!replayStore || typeof replayStore.claim !== "function") fail("BRIDGE_REPLAY_STORE_UNAVAILABLE");
  const claimed = await replayStore.claim({ nonce: request.nonce, requestId: request.requestId, expiresAtMs: request.expiresAtMs, fingerprint });
  if (claimed !== true) fail("BRIDGE_REPLAY_DETECTED");
  return Object.freeze({ requestId: request.requestId, clientId: request.clientId, expiresAtMs: request.expiresAtMs });
}

export async function signAcknowledgement(fields, secret, { cryptoImpl = globalThis.crypto } = {}) {
  const ack = { ...fields, v: VERSION };
  return Object.freeze({ ...ack, signature: await signature(ACK_DOMAIN, ack, secret, cryptoImpl) });
}

export async function verifyAcknowledgement(ack, { secret, nowMs = Date.now(), idempotencyStore, cryptoImpl = globalThis.crypto } = {}) {
  checkSecret(secret);
  if (!ack || typeof ack !== "object" || Array.isArray(ack)) fail("BRIDGE_ACK_INVALID");
  const keys = ["v", "ackId", "commandId", "leaseId", "clientId", "status", "issuedAtMs", "result", "signature"];
  exactKeys(ack, keys, "BRIDGE_ACK_FIELDS_INVALID");
  const { signature: supplied, ...unsigned } = ack;
  const fingerprint = await verifySignature(ACK_DOMAIN, unsigned, secret, supplied, cryptoImpl);
  if (ack.v !== VERSION || !validId(ack.ackId) || !validId(ack.commandId) || !validId(ack.leaseId) || ack.clientId !== CLIENT_ID || !["completed", "retryable_failure", "permanent_failure"].includes(ack.status)) fail("BRIDGE_ACK_IDENTITY_INVALID");
  if (!Number.isSafeInteger(ack.issuedAtMs) || ack.issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS || nowMs - ack.issuedAtMs > MAX_TTL_MS) fail("BRIDGE_ACK_TIME_INVALID");
  if (!boundedPlainObject(ack.result, MAX_ACK_RESULT_BYTES)) fail("BRIDGE_ACK_RESULT_INVALID");
  if (!idempotencyStore || typeof idempotencyStore.record !== "function") fail("BRIDGE_ACK_STORE_UNAVAILABLE");
  const outcome = await idempotencyStore.record({ ackId: ack.ackId, commandId: ack.commandId, leaseId: ack.leaseId, status: ack.status, fingerprint });
  if (!outcome || !["accepted", "duplicate"].includes(outcome.kind)) fail("BRIDGE_ACK_CONFLICT");
  return Object.freeze({ ...outcome, commandId: ack.commandId, status: ack.status });
}

export async function signLeasedCommand(fields, secret, { cryptoImpl = globalThis.crypto } = {}) {
  const command = { ...fields, v: VERSION };
  return Object.freeze({ ...command, signature: await signature(COMMAND_DOMAIN, command, secret, cryptoImpl) });
}
export async function signBatchResponse(fields, secret, { cryptoImpl = globalThis.crypto } = {}) {
  const batch = { ...fields, v: VERSION };
  return Object.freeze({ ...batch, signature: await signature(BATCH_DOMAIN, batch, secret, cryptoImpl) });
}

export const GMAIL_BRIDGE_AUTH_LIMITS = Object.freeze({ maxPollBytes: MAX_POLL_BYTES, maxTtlMs: MAX_TTL_MS, maxFutureSkewMs: MAX_FUTURE_SKEW_MS, maxAckResultBytes: MAX_ACK_RESULT_BYTES, maxCommandBytes: MAX_COMMAND_BYTES, maxBatch: MAX_BATCH, maxLeaseMs: MAX_LEASE_MS });

export async function verifyLeasedCommand(command, { secret, nowMs = Date.now(), expectedClientId = CLIENT_ID, cryptoImpl = globalThis.crypto } = {}) {
  if (!command || typeof command !== "object" || Array.isArray(command)) fail("BRIDGE_COMMAND_INVALID");
  const keys = ["v", "commandId", "clientId", "action", "payload", "leaseId", "leaseExpiresAtMs", "attempt", "issuedAtMs", "signature"];
  exactKeys(command, keys, "BRIDGE_COMMAND_FIELDS_INVALID");
  const { signature: supplied, ...unsigned } = command;
  await verifySignature(COMMAND_DOMAIN, unsigned, secret, supplied, cryptoImpl);
  if (command.v !== VERSION || !validId(command.commandId) || !validId(command.leaseId) ||
      command.clientId !== expectedClientId || !["PING", "READ_METADATA", "CREATE_DRAFT"].includes(command.action)) fail("BRIDGE_COMMAND_IDENTITY_INVALID");
  if (!Number.isSafeInteger(command.issuedAtMs) || !Number.isSafeInteger(command.leaseExpiresAtMs) ||
      command.issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS || command.leaseExpiresAtMs <= nowMs ||
      command.leaseExpiresAtMs <= command.issuedAtMs || command.leaseExpiresAtMs - command.issuedAtMs > MAX_LEASE_MS) fail("BRIDGE_COMMAND_LEASE_INVALID");
  if (!Number.isInteger(command.attempt) || command.attempt < 1 || command.attempt > 5) fail("BRIDGE_COMMAND_ATTEMPT_INVALID");
  if (!boundedPlainObject(command.payload, MAX_COMMAND_BYTES)) fail("BRIDGE_COMMAND_PAYLOAD_INVALID");
  return Object.freeze({ commandId: command.commandId, leaseId: command.leaseId, action: command.action, payload: command.payload, attempt: command.attempt, leaseExpiresAtMs: command.leaseExpiresAtMs });
}

export async function verifyBatchResponse(response, { secret, nowMs = Date.now(), expectedRequestId, expectedClientId = CLIENT_ID, cryptoImpl = globalThis.crypto } = {}) {
  if (!response || typeof response !== "object" || Array.isArray(response)) fail("BRIDGE_BATCH_INVALID");
  const keys = ["v", "requestId", "clientId", "issuedAtMs", "commands", "signature"];
  exactKeys(response, keys, "BRIDGE_BATCH_FIELDS_INVALID");
  const { signature: supplied, ...unsigned } = response;
  await verifySignature(BATCH_DOMAIN, unsigned, secret, supplied, cryptoImpl);
  if (response.v !== VERSION || !validId(response.requestId) ||
      (expectedRequestId !== undefined && response.requestId !== expectedRequestId) ||
      response.clientId !== expectedClientId) fail("BRIDGE_BATCH_PEER_INVALID");
  if (!Number.isSafeInteger(response.issuedAtMs) || response.issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS ||
      nowMs - response.issuedAtMs > MAX_TTL_MS) fail("BRIDGE_BATCH_TIME_INVALID");
  if (!Array.isArray(response.commands) || response.commands.length > MAX_BATCH) fail("BRIDGE_BATCH_SIZE_INVALID");
  const commandIds = new Set();
  const leaseIds = new Set();
  const commands = [];
  for (const command of response.commands) {
    const verified = await verifyLeasedCommand(command, { secret, nowMs, expectedClientId, cryptoImpl });
    if (commandIds.has(verified.commandId) || leaseIds.has(verified.leaseId)) fail("BRIDGE_BATCH_DUPLICATE_COMMAND");
    commandIds.add(verified.commandId);
    leaseIds.add(verified.leaseId);
    commands.push(verified);
  }
  return Object.freeze({ requestId: response.requestId, clientId: response.clientId, commands: Object.freeze(commands) });
}


function validateEnqueuePayload(action, payload) {
  if (!boundedPlainObject(payload, MAX_COMMAND_BYTES)) fail("BRIDGE_ENQUEUE_PAYLOAD_INVALID");
  const keys = Object.keys(payload);
  const allowed = action === "PING" ? []
    : action === "READ_METADATA" ? ["maxResults"]
    : action === "CREATE_DRAFT" ? ["to", "subject", "body"] : null;
  if (!allowed || keys.some(key => !allowed.includes(key))) fail("BRIDGE_ENQUEUE_PAYLOAD_FIELDS_INVALID");
  if (action === "READ_METADATA" && payload.maxResults !== undefined &&
      (!Number.isInteger(payload.maxResults) || payload.maxResults < 1 || payload.maxResults > 25)) {
    fail("BRIDGE_ENQUEUE_PAYLOAD_INVALID");
  }
  if (action === "CREATE_DRAFT") {
    if (typeof payload.to !== "string" || payload.to.length > 254 ||
        !/^[A-Za-z0-9.!#$%&'*+=?^`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/.test(payload.to) ||
        typeof payload.subject !== "string" || !payload.subject.trim() || payload.subject.length > 200 ||
        /[\r\n\x00-\x1f\x7f]/.test(payload.subject) ||
        typeof payload.body !== "string" || utf8(payload.body).byteLength > 16 * 1024 ||
        payload.body.includes("\u0000")) fail("BRIDGE_ENQUEUE_PAYLOAD_INVALID");
  }
}

export async function signEnqueueRequest(fields, secret, { cryptoImpl = globalThis.crypto } = {}) {
  const request = {
    ...fields,
    v: VERSION,
    type: "ENQUEUE",
    issuer: ENQUEUE_ISSUER,
    audience: ENQUEUE_AUDIENCE,
    clientId: ENQUEUE_CLIENT_ID,
  };
  return Object.freeze({ ...request, signature: await signature(ENQUEUE_DOMAIN, request, secret, cryptoImpl) });
}


async function verifyOwnerDraftApproval(request, secret, nowMs, cryptoImpl) {
  checkSecret(secret);
  const envelope = request.ownerApproval;
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) fail("BRIDGE_OWNER_APPROVAL_INVALID");
  exactKeys(envelope, ["approvalId", "approval", "signature"], "BRIDGE_OWNER_APPROVAL_FIELDS_INVALID");
  const approval = envelope.approval;
  if (!approval || typeof approval !== "object" || Array.isArray(approval)) fail("BRIDGE_OWNER_APPROVAL_INVALID");
  exactKeys(approval, ["version", "draft_id", "source_content_hash", "recipient", "subject",
    "body_sha256", "approved_by", "approved_at", "expires_at"], "BRIDGE_OWNER_APPROVAL_FIELDS_INVALID");
  if (approval.version !== 1 || typeof approval.draft_id !== "string" ||
      approval.draft_id !== request.draftId || envelope.approvalId !== request.idempotencyKey ||
      !/^[0-9a-f]{32}$/.test(envelope.approvalId) ||
      !/^[0-9a-f]{64}$/.test(approval.source_content_hash) ||
      !/^[0-9a-f]{64}$/.test(approval.body_sha256) ||
      typeof approval.approved_by !== "string" || !approval.approved_by.trim() || approval.approved_by.length > 200 ||
      approval.recipient !== request.payload.to || approval.subject !== request.payload.subject) {
    fail("BRIDGE_OWNER_APPROVAL_BINDING_INVALID");
  }
  const bodyDigest = new Uint8Array(await cryptoImpl.subtle.digest("SHA-256", utf8(request.payload.body)));
  const bodyHash = Array.from(bodyDigest, byte => byte.toString(16).padStart(2, "0")).join("");
  if (bodyHash !== approval.body_sha256) fail("BRIDGE_OWNER_APPROVAL_BODY_MISMATCH");
  if (typeof approval.approved_at !== "string" || !/(?:Z|[+-]\\d{2}:\\d{2})$/.test(approval.approved_at) ||
      typeof approval.expires_at !== "string" || !/(?:Z|[+-]\\d{2}:\\d{2})$/.test(approval.expires_at)) {
    fail("BRIDGE_OWNER_APPROVAL_TIME_INVALID");
  }
  const approvedAt = Date.parse(approval.approved_at);
  const expiresAt = Date.parse(approval.expires_at);
  if (!Number.isFinite(approvedAt) || !Number.isFinite(expiresAt) ||
      expiresAt <= approvedAt || expiresAt - approvedAt > 24 * 60 * 60 * 1000 ||
      approvedAt > nowMs + MAX_FUTURE_SKEW_MS || expiresAt <= nowMs) {
    fail("BRIDGE_OWNER_APPROVAL_TIME_INVALID");
  }
  if (typeof envelope.signature !== "string" || !/^[0-9a-f]{64}$/.test(envelope.signature)) {
    fail("BRIDGE_OWNER_APPROVAL_SIGNATURE_INVALID");
  }
  const key = await importHmacKey(secret, cryptoImpl);
  const supplied = Uint8Array.from(envelope.signature.match(/../g), pair => parseInt(pair, 16));
  let valid = false;
  try { valid = await cryptoImpl.subtle.verify("HMAC", key, supplied, utf8(OWNER_APPROVAL_DOMAIN + canonicalize(approval))); }
  catch { valid = false; }
  if (!valid) fail("BRIDGE_OWNER_APPROVAL_SIGNATURE_INVALID");
  const approvalIdInput = canonicalize(approval) + ":" + envelope.signature;
  const idDigest = new Uint8Array(await cryptoImpl.subtle.digest("SHA-256", utf8(approvalIdInput)));
  const computedId = Array.from(idDigest, byte => byte.toString(16).padStart(2, "0")).join("").slice(0, 32);
  if (computedId !== envelope.approvalId) fail("BRIDGE_OWNER_APPROVAL_ID_MISMATCH");
  return Object.freeze({ approvalId: envelope.approvalId, draftId: approval.draft_id });
}
\nexport async function verifyEnqueueRequest(request, {
  secret,
  ownerApprovalSecret,
  nowMs = Date.now(),
  cryptoImpl = globalThis.crypto,
} = {}) {
  checkSecret(secret);
  if (!request || typeof request !== "object" || Array.isArray(request)) fail("BRIDGE_ENQUEUE_INVALID");
  if (utf8(JSON.stringify(request)).byteLength > MAX_ENQUEUE_BYTES) fail("BRIDGE_ENQUEUE_TOO_LARGE");
  const baseKeys = ["v", "type", "issuer", "audience", "clientId", "commandId", "idempotencyKey",
    "action", "payload", "issuedAtMs", "expiresAtMs", "signature"];
  const keys = request.action === "CREATE_DRAFT" ? [...baseKeys, "draftId", "ownerApproval"] : baseKeys;
  exactKeys(request, keys, "BRIDGE_ENQUEUE_FIELDS_INVALID");
  if (request.v !== VERSION || request.type !== "ENQUEUE" || request.issuer !== ENQUEUE_ISSUER ||
      request.audience !== ENQUEUE_AUDIENCE || request.clientId !== ENQUEUE_CLIENT_ID) {
    fail("BRIDGE_ENQUEUE_PEER_INVALID");
  }
  const { signature: supplied, ...unsigned } = request;
  await verifySignature(ENQUEUE_DOMAIN, unsigned, secret, supplied, cryptoImpl);
  if (!validId(request.commandId) || !validId(request.idempotencyKey)) fail("BRIDGE_ENQUEUE_IDENTITY_INVALID");
  if (!Number.isSafeInteger(request.issuedAtMs) || !Number.isSafeInteger(request.expiresAtMs) ||
      request.issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS || request.expiresAtMs <= nowMs ||
      request.expiresAtMs <= request.issuedAtMs || request.expiresAtMs - request.issuedAtMs > MAX_TTL_MS) {
    fail("BRIDGE_ENQUEUE_TIME_INVALID");
  }
  if (!["PING", "READ_METADATA", "CREATE_DRAFT"].includes(request.action)) fail("BRIDGE_ENQUEUE_ACTION_NOT_ALLOWED");
  validateEnqueuePayload(request.action, request.payload);
  if (request.action === "CREATE_DRAFT") {
    if (typeof request.draftId !== "string" || !request.draftId || request.draftId.length > 256) fail("BRIDGE_ENQUEUE_DRAFT_ID_INVALID");
    if (typeof ownerApprovalSecret !== "string" || utf8(ownerApprovalSecret).byteLength < 32) fail("BRIDGE_OWNER_APPROVAL_NOT_CONFIGURED");
    await verifyOwnerDraftApproval(request, ownerApprovalSecret, nowMs, cryptoImpl);
  }
  const stableIdentity = { commandId: request.commandId, idempotencyKey: request.idempotencyKey,
    action: request.action, payload: request.payload, draftId: request.draftId ?? null,
    approvalId: request.ownerApproval?.approvalId ?? null };
  const digest = new Uint8Array(await cryptoImpl.subtle.digest("SHA-256", utf8(canonicalize(stableIdentity))));
  const fingerprint = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
  return Object.freeze({
    commandId: request.commandId,
    idempotencyKey: request.idempotencyKey,
    fingerprint,
    action: request.action,
    payload: request.payload,
    draftId: request.draftId ?? null,
    approvalId: request.ownerApproval?.approvalId ?? null,
    expiresAtMs: request.expiresAtMs,
  });
}
