import test from "node:test";
import assert from "node:assert/strict";
import { signBridgeEnvelope, verifyBridgeEnvelope, signPollRequest, verifyPollRequest } from "../src/protocol.mjs";

const SECRET = "local-test-secret-that-is-at-least-32-bytes";
const NOW = 1_800_000_000_000;

function fields(overrides = {}) {
  return {
    issuer: "abh",
    audience: "abh-gmail-bridge",
    requestId: "request_123456789012",
    nonce: "nonce_123456789012",
    issuedAtMs: NOW,
    expiresAtMs: NOW + 60_000,
    action: "PING",
    payload: {},
    ...overrides,
  };
}

function replayStore() {
  const seen = new Set();
  return {
    async claim({ nonce, requestId }) {
      if (seen.has("n:" + nonce) || seen.has("r:" + requestId)) return false;
      seen.add("n:" + nonce);
      seen.add("r:" + requestId);
      return true;
    },
  };
}

async function verify(overrides = {}, options = {}) {
  const envelope = signBridgeEnvelope(fields(overrides), SECRET);
  return verifyBridgeEnvelope(envelope, {
    secret: SECRET,
    nowMs: NOW,
    replayStore: replayStore(),
    ...options,
  });
}

test("accepts a valid, signed, short-lived command", async () => {
  const result = await verify({ action: "CREATE_DRAFT", payload: { to: "owner@example.com", subject: "Test draft", body: "Draft only" } });
  assert.equal(result.action, "CREATE_DRAFT");
  assert.equal(result.requestId, "request_123456789012");
});

test("rejects signature tampering", async () => {
  const envelope = signBridgeEnvelope(fields(), SECRET);
  const tampered = { ...envelope, action: "CREATE_DRAFT" };
  await assert.rejects(
    verifyBridgeEnvelope(tampered, { secret: SECRET, nowMs: NOW, replayStore: replayStore() }),
    { code: "BRIDGE_SIGNATURE_INVALID" },
  );
});

test("rejects unknown peers", async () => {
  await assert.rejects(verify({ issuer: "attacker" }), { code: "BRIDGE_PEER_INVALID" });
});

test("rejects expired, overlong, and future-dated envelopes", async () => {
  await assert.rejects(verify({ expiresAtMs: NOW }), { code: "BRIDGE_TIME_WINDOW_INVALID" });
  await assert.rejects(verify({ expiresAtMs: NOW + 121_000 }), { code: "BRIDGE_TIME_WINDOW_INVALID" });
  await assert.rejects(verify({ issuedAtMs: NOW + 31_000 }), { code: "BRIDGE_TIME_WINDOW_INVALID" });
});

test("rejects unsupported send action by default", async () => {
  await assert.rejects(verify({ action: "SEND" }), { code: "BRIDGE_ACTION_NOT_ALLOWED" });
});

test("rejects replayed nonce or request ID", async () => {
  const store = replayStore();
  const envelope = signBridgeEnvelope(fields(), SECRET);
  const options = { secret: SECRET, nowMs: NOW, replayStore: store };
  await verifyBridgeEnvelope(envelope, options);
  await assert.rejects(verifyBridgeEnvelope(envelope, options), { code: "BRIDGE_REPLAY_DETECTED" });
});

test("requires atomic replay store and a strong shared secret", async () => {
  const envelope = signBridgeEnvelope(fields(), SECRET);
  await assert.rejects(
    verifyBridgeEnvelope(envelope, { secret: "short", nowMs: NOW, replayStore: replayStore() }),
    { code: "BRIDGE_SECRET_INVALID" },
  );
  await assert.rejects(
    verifyBridgeEnvelope(envelope, { secret: SECRET, nowMs: NOW }),
    { code: "BRIDGE_REPLAY_STORE_UNAVAILABLE" },
  );
});

test("rejects non-allowlisted payload structures", async () => {
  await assert.rejects(verify({ payload: ["not", "an", "object"] }), { code: "BRIDGE_PAYLOAD_INVALID" });
});

test("rejects extra envelope and payload fields", async () => {
  const envelope = signBridgeEnvelope({ ...fields(), extra: true }, SECRET);
  await assert.rejects(
    verifyBridgeEnvelope(envelope, { secret: SECRET, nowMs: NOW, replayStore: replayStore() }),
    { code: "BRIDGE_ENVELOPE_FIELDS_INVALID" },
  );
  await assert.rejects(
    verify({ action: "PING", payload: { send: true } }),
    { code: "BRIDGE_PAYLOAD_FIELDS_INVALID" },
  );
});

test("validates draft recipient and bounded metadata request", async () => {
  await assert.rejects(
    verify({ action: "CREATE_DRAFT", payload: { to: "not-an-email", subject: "x", body: "y" } }),
    { code: "BRIDGE_PAYLOAD_INVALID" },
  );
  const result = await verify({ action: "READ_METADATA", payload: { maxResults: 25 } });
  assert.equal(result.payload.maxResults, 25);
});

test("matches the cross-runtime HMAC golden vector", () => {
  const secret = "golden-vector-secret-at-least-32-bytes-long";
  const envelope = signBridgeEnvelope({
    issuer: "abh",
    audience: "abh-gmail-bridge",
    requestId: "request_123456789012",
    nonce: "nonce_123456789012",
    issuedAtMs: 1_800_000_000_000,
    expiresAtMs: 1_800_000_060_000,
    action: "PING",
    payload: {},
  }, secret);
  assert.equal(envelope.signature, "JMoqMf_0KRKmrHlq_T7bwniAuPpe9nSpphFPBlyZnO4");
});

function pollFields(overrides = {}) {
  return {
    requestId: "request_123456789012",
    nonce: "nonce_123456789012",
    issuedAtMs: NOW,
    expiresAtMs: NOW + 120_000,
    ...overrides,
  };
}

test("signs and verifies an authenticated polling request", async () => {
  const request = signPollRequest(pollFields(), SECRET);
  const result = await verifyPollRequest(request, { secret: SECRET, nowMs: NOW, replayStore: replayStore() });
  assert.equal(result.clientId, "project-gmail-bridge");
  assert.equal(result.requestId, "request_123456789012");
});

test("rejects tampered, replayed, and incorrectly addressed polling requests", async () => {
  const request = signPollRequest(pollFields(), SECRET);
  const tampered = { ...request, clientId: "other-client" };
  await assert.rejects(
    verifyPollRequest(tampered, { secret: SECRET, nowMs: NOW, replayStore: replayStore() }),
    { code: "BRIDGE_POLL_PEER_INVALID" },
  );
  const store = replayStore();
  const options = { secret: SECRET, nowMs: NOW, replayStore: store };
  await verifyPollRequest(request, options);
  await assert.rejects(verifyPollRequest(request, options), { code: "BRIDGE_REPLAY_DETECTED" });
});

test("matches the Apps Script polling HMAC golden vector", () => {
  const request = signPollRequest(pollFields(), "golden-vector-secret-at-least-32-bytes-long");
  assert.equal(request.signature, "lnaNTgAYQRyjaykrMsu-IzwgbUelDw7mOp2ZfRE_UR4");
});
