/**
 * ABH private Gmail bridge protocol — Google Apps Script V8 reference.
 * Source-only: do not create/authorize a project or install a trigger yet.
 */

const ABH_BRIDGE_VERSION_ = 1;
const ABH_BRIDGE_ISSUER_ = "abh";
const ABH_BRIDGE_AUDIENCE_ = "abh-gmail-bridge";
const ABH_BRIDGE_MAX_TTL_MS_ = 120000;
const ABH_BRIDGE_FUTURE_SKEW_MS_ = 30000;
const ABH_BRIDGE_MAX_BYTES_ = 32768;
const ABH_BRIDGE_REPLAY_PROPERTY_ = "ABH_GMAIL_BRIDGE_REPLAY_V1";
const ABH_BRIDGE_REPLAY_MAX_KEYS_ = 80;

function abhCanonicalJson_(value, depth) {
  depth = depth || 0;
  if (depth > 12) throw new Error("BRIDGE_JSON_DEPTH_INVALID");
  if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("BRIDGE_JSON_NUMBER_INVALID");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(function(item) { return abhCanonicalJson_(item, depth + 1); }).join(",") + "]";
  }
  if (!value || typeof value !== "object" || Object.prototype.toString.call(value) !== "[object Object]") {
    throw new Error("BRIDGE_JSON_VALUE_INVALID");
  }
  const keys = Object.keys(value).sort();
  if (keys.some(function(key) { return key === "__proto__" || key === "constructor" || key === "prototype"; })) {
    throw new Error("BRIDGE_JSON_KEY_INVALID");
  }
  return "{" + keys.map(function(key) {
    return JSON.stringify(key) + ":" + abhCanonicalJson_(value[key], depth + 1);
  }).join(",") + "}";
}

function abhHmacBase64Url_(value, secret) {
  const bytes = Utilities.computeHmacSha256Signature(value, secret);
  return Utilities.base64EncodeWebSafe(bytes).replace(/=+$/g, "");
}

function abhConstantTimeEqual_(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  let difference = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) {
    difference |= (left.charCodeAt(i % Math.max(left.length, 1)) || 0) ^
      (right.charCodeAt(i % Math.max(right.length, 1)) || 0);
  }
  return difference === 0;
}

function abhValidatePayload_(action, payload) {
  const keys = Object.keys(payload);
  const allowed = action === "PING" ? []
    : action === "READ_METADATA" ? ["maxResults"]
    : action === "CREATE_DRAFT" ? ["to", "subject", "body"] : null;
  if (!allowed || keys.some(function(key) { return allowed.indexOf(key) < 0; })) {
    throw new Error("BRIDGE_PAYLOAD_FIELDS_INVALID");
  }
  if (action === "READ_METADATA" && payload.maxResults !== undefined &&
      (!Number.isInteger(payload.maxResults) || payload.maxResults < 1 || payload.maxResults > 25)) {
    throw new Error("BRIDGE_PAYLOAD_INVALID");
  }
  if (action === "CREATE_DRAFT") {
    if (typeof payload.to !== "string" || payload.to.length > 254 ||
        !/^[A-Za-z0-9.!#$%&'*+=?^`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/.test(payload.to) ||
        typeof payload.subject !== "string" || !payload.subject.trim() || payload.subject.length > 200 ||
        /[\r\n\x00-\x1f\x7f]/.test(payload.subject) ||
        typeof payload.body !== "string" || Utilities.newBlob(payload.body).getBytes().length > 16384 ||
        payload.body.indexOf("\u0000") >= 0) {
      throw new Error("BRIDGE_PAYLOAD_INVALID");
    }
  }
}

function abhReplayHash_(value) {
  const digest = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, value, Utilities.Charset.UTF_8);
  return Utilities.base64EncodeWebSafe(digest).replace(/=+$/g, "");
}

/**
 * ScriptProperties is protected by a script-wide lock. The bounded record
 * count keeps the single property below Apps Script's per-value size limit.
 * Any lock, parse, quota, or capacity failure must abort command processing.
 */
function abhValidateReplayRecords_(records, nowMs) {
  if (!records || typeof records !== "object" || Array.isArray(records)) {
    throw new Error("BRIDGE_REPLAY_STORE_CORRUPT");
  }
  const keyPattern = /^[nr]:[A-Za-z0-9_-]{43}$/;
  const maximumExpiry = nowMs + ABH_BRIDGE_MAX_TTL_MS_ + ABH_BRIDGE_FUTURE_SKEW_MS_;
  Object.keys(records).forEach(function(key) {
    const expiresAtMs = records[key];
    // Malformed entries must not be pruned: doing so could make a previously
    // claimed nonce/request ID reusable after partial property corruption.
    if (!keyPattern.test(key) || !Number.isSafeInteger(expiresAtMs) ||
        expiresAtMs <= 0 || expiresAtMs > maximumExpiry) {
      throw new Error("BRIDGE_REPLAY_STORE_CORRUPT");
    }
    if (expiresAtMs <= nowMs) delete records[key];
  });
  return records;
}

function abhReplayLedgerValidationTest_() {
  const nowMs = 1800000000000;
  const expiredKey = "n:" + new Array(44).join("A");
  const liveKey = "r:" + new Array(44).join("B");
  const records = {};
  records[expiredKey] = nowMs - 1;
  records[liveKey] = nowMs + 1000;
  abhValidateReplayRecords_(records, nowMs);
  if (Object.keys(records).length !== 1 || records[liveKey] !== nowMs + 1000) {
    throw new Error("BRIDGE_REPLAY_TEST_EXPIRY_PRUNE_FAILED");
  }

  const malformedExpiry = {};
  malformedExpiry[expiredKey] = "not-a-timestamp";
  let malformedRejected = false;
  try {
    abhValidateReplayRecords_(malformedExpiry, nowMs);
  } catch (error) {
    malformedRejected = String(error && error.message || error) === "BRIDGE_REPLAY_STORE_CORRUPT";
  }
  if (!malformedRejected) throw new Error("BRIDGE_REPLAY_TEST_MALFORMED_EXPIRY_ACCEPTED");

  const malformedKey = { unexpected: nowMs + 1000 };
  let keyRejected = false;
  try {
    abhValidateReplayRecords_(malformedKey, nowMs);
  } catch (error) {
    keyRejected = String(error && error.message || error) === "BRIDGE_REPLAY_STORE_CORRUPT";
  }
  if (!keyRejected) throw new Error("BRIDGE_REPLAY_TEST_MALFORMED_KEY_ACCEPTED");
  return "OK";
}

function abhClaimReplay_(nonce, requestId, expiresAtMs) {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(5000)) throw new Error("BRIDGE_REPLAY_LOCK_UNAVAILABLE");
  try {
    const properties = PropertiesService.getScriptProperties();
    const raw = properties.getProperty(ABH_BRIDGE_REPLAY_PROPERTY_);
    let records;
    try {
      records = raw ? JSON.parse(raw) : {};
    } catch (error) {
      throw new Error("BRIDGE_REPLAY_STORE_CORRUPT");
    }
    const now = Date.now();
    abhValidateReplayRecords_(records, now);
    const nonceKey = "n:" + abhReplayHash_(nonce);
    const requestKey = "r:" + abhReplayHash_(requestId);
    if (Object.prototype.hasOwnProperty.call(records, nonceKey) ||
        Object.prototype.hasOwnProperty.call(records, requestKey)) {
      throw new Error("BRIDGE_REPLAY_DETECTED");
    }
    if (Object.keys(records).length + 2 > ABH_BRIDGE_REPLAY_MAX_KEYS_) {
      throw new Error("BRIDGE_REPLAY_STORE_CAPACITY");
    }
    records[nonceKey] = expiresAtMs;
    records[requestKey] = expiresAtMs;
    const serialized = JSON.stringify(records);
    if (Utilities.newBlob(serialized).getBytes().length > 8000) {
      throw new Error("BRIDGE_REPLAY_STORE_CAPACITY");
    }
    properties.setProperty(ABH_BRIDGE_REPLAY_PROPERTY_, serialized);
    return true;
  } finally {
    lock.releaseLock();
  }
}

/**
 * Verify a signed ABH command before any Gmail service is invoked.
 * The replay claim is made only after signature, identity, time and payload checks.
 */
function abhVerifyCommandEnvelope_(envelope, secret, nowMs) {
  nowMs = nowMs === undefined ? Date.now() : nowMs;
  if (typeof secret !== "string" || Utilities.newBlob(secret).getBytes().length < 32) {
    throw new Error("BRIDGE_SECRET_INVALID");
  }
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new Error("BRIDGE_ENVELOPE_INVALID");
  }
  if (Utilities.newBlob(JSON.stringify(envelope)).getBytes().length > ABH_BRIDGE_MAX_BYTES_) {
    throw new Error("BRIDGE_ENVELOPE_TOO_LARGE");
  }
  const required = ["v", "issuer", "audience", "requestId", "nonce", "issuedAtMs",
    "expiresAtMs", "action", "payload", "signature"];
  const keys = Object.keys(envelope);
  if (keys.some(function(key) { return required.indexOf(key) < 0; }) ||
      required.some(function(key) { return !Object.prototype.hasOwnProperty.call(envelope, key); })) {
    throw new Error("BRIDGE_ENVELOPE_FIELDS_INVALID");
  }
  if (typeof envelope.signature !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(envelope.signature)) {
    throw new Error("BRIDGE_SIGNATURE_INVALID");
  }
  const unsigned = {};
  required.filter(function(key) { return key !== "signature"; }).forEach(function(key) {
    unsigned[key] = envelope[key];
  });
  const expected = abhHmacBase64Url_(abhCanonicalJson_(unsigned), secret);
  if (!abhConstantTimeEqual_(envelope.signature, expected)) throw new Error("BRIDGE_SIGNATURE_INVALID");

  if (envelope.v !== ABH_BRIDGE_VERSION_) throw new Error("BRIDGE_VERSION_UNSUPPORTED");
  if (envelope.issuer !== ABH_BRIDGE_ISSUER_ || envelope.audience !== ABH_BRIDGE_AUDIENCE_) {
    throw new Error("BRIDGE_PEER_INVALID");
  }
  const idPattern = /^[A-Za-z0-9_-]{16,128}$/;
  if (typeof envelope.requestId !== "string" || !idPattern.test(envelope.requestId) ||
      typeof envelope.nonce !== "string" || !idPattern.test(envelope.nonce)) {
    throw new Error("BRIDGE_ID_INVALID");
  }
  if (!Number.isSafeInteger(envelope.issuedAtMs) || !Number.isSafeInteger(envelope.expiresAtMs) ||
      envelope.issuedAtMs > nowMs + ABH_BRIDGE_FUTURE_SKEW_MS_ ||
      envelope.expiresAtMs <= nowMs || envelope.expiresAtMs <= envelope.issuedAtMs ||
      envelope.expiresAtMs - envelope.issuedAtMs > ABH_BRIDGE_MAX_TTL_MS_) {
    throw new Error("BRIDGE_TIME_WINDOW_INVALID");
  }
  if (!envelope.payload || typeof envelope.payload !== "object" || Array.isArray(envelope.payload)) {
    throw new Error("BRIDGE_PAYLOAD_INVALID");
  }
  abhCanonicalJson_(envelope.payload);
  abhValidatePayload_(envelope.action, envelope.payload);
  abhClaimReplay_(envelope.nonce, envelope.requestId, envelope.expiresAtMs);

  return {
    requestId: envelope.requestId,
    action: envelope.action,
    payload: envelope.payload,
    expiresAtMs: envelope.expiresAtMs
  };
}


/**
 * Create an authenticated polling request. The caller must send this only
 * over HTTPS to the pinned ABH queue origin; no URL is embedded here.
 */
function abhCreatePollRequest_(secret, nowMs, requestId, nonce) {
  nowMs = nowMs === undefined ? Date.now() : nowMs;
  if (typeof secret !== "string" || Utilities.newBlob(secret).getBytes().length < 32) {
    throw new Error("BRIDGE_SECRET_INVALID");
  }
  const idPattern = /^[A-Za-z0-9_-]{16,128}$/;
  if (!idPattern.test(requestId || "") || !idPattern.test(nonce || "")) throw new Error("BRIDGE_ID_INVALID");
  const unsigned = {
    v: ABH_BRIDGE_VERSION_,
    type: "POLL",
    issuer: "abh-gmail-bridge",
    audience: "abh-command-queue",
    clientId: "project-gmail-bridge",
    requestId: requestId,
    nonce: nonce,
    issuedAtMs: nowMs,
    expiresAtMs: nowMs + ABH_BRIDGE_MAX_TTL_MS_
  };
  const signature = abhHmacBase64Url_("ABH-GMAIL-POLL-V1\n" + abhCanonicalJson_(unsigned), secret);
  unsigned.signature = signature;
  return unsigned;
}

/** Synthetic deterministic poll signature vector; does not access network or Gmail. */
function abhPollGoldenVectorTest_() {
  const secret = "golden-vector-secret-at-least-32-bytes-long";
  const request = abhCreatePollRequest_(secret, 1800000000000, "request_123456789012", "nonce_123456789012");
  const expected = "lnaNTgAYQRyjaykrMsu-IzwgbUelDw7mOp2ZfRE_UR4";
  if (!abhConstantTimeEqual_(request.signature, expected)) throw new Error("BRIDGE_POLL_GOLDEN_VECTOR_FAILED");
  return true;
}

/** Run manually in the Apps Script editor only after code review; uses synthetic data. */
function abhProtocolGoldenVectorTest_() {
  const secret = "golden-vector-secret-at-least-32-bytes-long";
  const canonical = '{"action":"PING","audience":"abh-gmail-bridge","expiresAtMs":1800000060000,"issuedAtMs":1800000000000,"issuer":"abh","nonce":"nonce_123456789012","payload":{},"requestId":"request_123456789012","v":1}';
  const expected = "JMoqMf_0KRKmrHlq_T7bwniAuPpe9nSpphFPBlyZnO4";
  const actual = abhHmacBase64Url_(canonical, secret);
  if (!abhConstantTimeEqual_(actual, expected)) throw new Error("BRIDGE_GOLDEN_VECTOR_FAILED");
  return true;
}

/**
 * Verify the Node queue-contract command and signed batch response.
 * This remains source-only: no HTTP request, queue mutation, or Gmail call.
 */
function abhVerifyQueueSignature_(domain, unsigned, signature, secret) {
  if (typeof signature !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(signature)) {
    throw new Error("QUEUE_SIGNATURE_INVALID");
  }
  const expected = abhHmacBase64Url_(domain + abhCanonicalJson_(unsigned), secret);
  if (!abhConstantTimeEqual_(signature, expected)) throw new Error("QUEUE_SIGNATURE_INVALID");
}

function abhVerifyLeasedCommand_(command, secret, nowMs) {
  if (!command || typeof command !== "object" || Array.isArray(command)) {
    throw new Error("QUEUE_COMMAND_INVALID");
  }
  const required = ["v", "commandId", "clientId", "action", "payload", "leaseId",
    "leaseExpiresAtMs", "attempt", "issuedAtMs", "signature"];
  const keys = Object.keys(command);
  if (keys.some(function(key) { return required.indexOf(key) < 0; }) ||
      required.some(function(key) { return !Object.prototype.hasOwnProperty.call(command, key); })) {
    throw new Error("QUEUE_COMMAND_FIELDS_INVALID");
  }
  const unsigned = {};
  required.filter(function(key) { return key !== "signature"; }).forEach(function(key) {
    unsigned[key] = command[key];
  });
  abhVerifyQueueSignature_("ABH-GMAIL-COMMAND-V1\n", unsigned, command.signature, secret);

  const idPattern = /^[A-Za-z0-9_-]{16,128}$/;
  if (command.v !== 1 || !idPattern.test(command.commandId || "") ||
      !idPattern.test(command.leaseId || "") || command.clientId !== "project-gmail-bridge" ||
      ["PING", "READ_METADATA", "CREATE_DRAFT"].indexOf(command.action) < 0) {
    throw new Error("QUEUE_COMMAND_IDENTITY_INVALID");
  }
  if (!Number.isSafeInteger(command.issuedAtMs) || !Number.isSafeInteger(command.leaseExpiresAtMs) ||
      command.issuedAtMs > nowMs + 30000 || command.leaseExpiresAtMs <= nowMs ||
      command.leaseExpiresAtMs <= command.issuedAtMs ||
      command.leaseExpiresAtMs - command.issuedAtMs > 5 * 60 * 1000) {
    throw new Error("QUEUE_LEASE_INVALID");
  }
  if (!Number.isInteger(command.attempt) || command.attempt < 1 || command.attempt > 5) {
    throw new Error("QUEUE_ATTEMPT_INVALID");
  }
  if (!command.payload || typeof command.payload !== "object" || Array.isArray(command.payload) ||
      Utilities.newBlob(abhCanonicalJson_(command.payload)).getBytes().length > 16 * 1024) {
    throw new Error("QUEUE_PAYLOAD_INVALID");
  }
  abhCanonicalJson_(command.payload);
  return {
    commandId: command.commandId,
    leaseId: command.leaseId,
    action: command.action,
    payload: command.payload,
    attempt: command.attempt,
    leaseExpiresAtMs: command.leaseExpiresAtMs
  };
}

function abhVerifyBatchResponse_(response, secret, expectedRequestId, nowMs) {
  nowMs = nowMs === undefined ? Date.now() : nowMs;
  if (typeof secret !== "string" || Utilities.newBlob(secret).getBytes().length < 32) {
    throw new Error("QUEUE_SECRET_INVALID");
  }
  if (!response || typeof response !== "object" || Array.isArray(response)) {
    throw new Error("QUEUE_BATCH_INVALID");
  }
  const required = ["v", "requestId", "clientId", "issuedAtMs", "commands", "signature"];
  const keys = Object.keys(response);
  if (keys.some(function(key) { return required.indexOf(key) < 0; }) ||
      required.some(function(key) { return !Object.prototype.hasOwnProperty.call(response, key); })) {
    throw new Error("QUEUE_BATCH_FIELDS_INVALID");
  }
  const unsigned = {};
  required.filter(function(key) { return key !== "signature"; }).forEach(function(key) {
    unsigned[key] = response[key];
  });
  abhVerifyQueueSignature_("ABH-GMAIL-BATCH-V1\n", unsigned, response.signature, secret);

  const idPattern = /^[A-Za-z0-9_-]{16,128}$/;
  if (response.v !== 1 || !idPattern.test(response.requestId || "") ||
      response.requestId !== expectedRequestId || response.clientId !== "project-gmail-bridge") {
    throw new Error("QUEUE_BATCH_PEER_INVALID");
  }
  if (!Number.isSafeInteger(response.issuedAtMs) ||
      response.issuedAtMs > nowMs + 30000 || nowMs - response.issuedAtMs > 2 * 60 * 1000) {
    throw new Error("QUEUE_BATCH_TIME_INVALID");
  }
  if (!Array.isArray(response.commands) || response.commands.length > 5) {
    throw new Error("QUEUE_BATCH_SIZE_INVALID");
  }
  const commandIds = {};
  const leaseIds = {};
  const verified = response.commands.map(function(command) {
    const result = abhVerifyLeasedCommand_(command, secret, nowMs);
    if (Object.prototype.hasOwnProperty.call(commandIds, result.commandId) ||
        Object.prototype.hasOwnProperty.call(leaseIds, result.leaseId)) {
      throw new Error("QUEUE_BATCH_DUPLICATE_COMMAND");
    }
    commandIds[result.commandId] = true;
    leaseIds[result.leaseId] = true;
    return result;
  });
  return {
    requestId: response.requestId,
    clientId: response.clientId,
    commands: verified
  };
}

/** Cross-runtime synthetic Node/Apps Script command+batch vector; no Gmail/network. */
function abhQueueBatchGoldenVectorTest_() {
  const secret = "golden-vector-secret-at-least-32-bytes-long";
  const command = {
    v: 1,
    commandId: "command_123456789012",
    clientId: "project-gmail-bridge",
    action: "PING",
    payload: {},
    leaseId: "lease_123456789012",
    leaseExpiresAtMs: 1800000060000,
    attempt: 1,
    issuedAtMs: 1800000000000,
    signature: "Qp5r_wXBkiUxEIySRsuEdlZSzekBVbWI_o_Ew8PiQ-Y"
  };
  const response = {
    v: 1,
    requestId: "request_123456789012",
    clientId: "project-gmail-bridge",
    issuedAtMs: 1800000000000,
    commands: [command],
    signature: "rjttHj01NLwaJBLjl4JBVavePZKRlwCdkkxB_bPV8o4"
  };
  const verified = abhVerifyBatchResponse_(response, secret, "request_123456789012", 1800000000000);
  if (verified.commands.length !== 1 || verified.commands[0].commandId !== command.commandId ||
      verified.commands[0].action !== "PING") {
    throw new Error("QUEUE_BATCH_GOLDEN_VECTOR_FAILED");
  }
  return "OK";
}

/**
 * Build a signed, bounded acknowledgement for the ABH queue.
 * This helper only creates an envelope; it does not transmit or persist it.
 */
function abhCreateAcknowledgement_(fields, secret) {
  if (typeof secret !== "string" || Utilities.newBlob(secret).getBytes().length < 32) {
    throw new Error("QUEUE_SECRET_INVALID");
  }
  if (!fields || typeof fields !== "object" || Array.isArray(fields)) {
    throw new Error("QUEUE_ACK_INVALID");
  }
  const allowed = ["ackId", "commandId", "leaseId", "clientId", "status", "issuedAtMs", "result"];
  const keys = Object.keys(fields);
  if (keys.some(function(key) { return allowed.indexOf(key) < 0; }) ||
      allowed.some(function(key) { return !Object.prototype.hasOwnProperty.call(fields, key); })) {
    throw new Error("QUEUE_ACK_FIELDS_INVALID");
  }
  const idPattern = /^[A-Za-z0-9_-]{16,128}$/;
  if (!idPattern.test(fields.ackId || "") || !idPattern.test(fields.commandId || "") ||
      !idPattern.test(fields.leaseId || "") || fields.clientId !== "project-gmail-bridge" ||
      ["completed", "retryable_failure", "permanent_failure"].indexOf(fields.status) < 0) {
    throw new Error("QUEUE_ACK_IDENTITY_INVALID");
  }
  if (!Number.isSafeInteger(fields.issuedAtMs)) throw new Error("QUEUE_ACK_TIME_INVALID");
  if (!fields.result || typeof fields.result !== "object" || Array.isArray(fields.result) ||
      Utilities.newBlob(abhCanonicalJson_(fields.result)).getBytes().length > 4 * 1024) {
    throw new Error("QUEUE_ACK_RESULT_INVALID");
  }
  const unsigned = {
    v: 1,
    ackId: fields.ackId,
    commandId: fields.commandId,
    leaseId: fields.leaseId,
    clientId: fields.clientId,
    status: fields.status,
    issuedAtMs: fields.issuedAtMs,
    result: fields.result
  };
  unsigned.signature = abhHmacBase64Url_("ABH-GMAIL-ACK-V1\n" + abhCanonicalJson_(unsigned), secret);
  return unsigned;
}

/** Synthetic ACK vector shared with the Node queue-contract test. */
function abhAcknowledgementGoldenVectorTest_() {
  const ack = abhCreateAcknowledgement_({
    ackId: "acknowledgement_1234",
    commandId: "command_123456789012",
    leaseId: "lease_123456789012",
    clientId: "project-gmail-bridge",
    status: "completed",
    issuedAtMs: 1800000000000,
    result: { code: "OK" }
  }, "golden-vector-secret-at-least-32-bytes-long");
  if (!abhConstantTimeEqual_(ack.signature, "L0_PFxteFb4HgOTX3UZNhAGpfIxy8hRI6N8yQbO06vs")) {
    throw new Error("QUEUE_ACK_GOLDEN_VECTOR_FAILED");
  }
  return "OK";
}
