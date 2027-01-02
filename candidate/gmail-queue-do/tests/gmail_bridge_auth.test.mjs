import { test } from "vitest";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import {
  signPollRequest, verifyPollRequest, signAcknowledgement, verifyAcknowledgement,
  signLeasedCommand, signBatchResponse, signEnqueueRequest, verifyEnqueueRequest, canonicalize,
} from "../src/gmail_bridge_auth.mjs";

const secret = "synthetic-bridge-secret-material-at-least-32-bytes";
const now = 1800000000000;
const requestId = "abcdefghijklmnopQRSTUVWX";
function replayStore() {
  const seen = new Set();
  return { async claim({ nonce, requestId }) {
    if (seen.has(nonce) || seen.has(requestId)) return false;
    seen.add(nonce); seen.add(requestId); return true;
  } };
}
function ackStore() {
  const records = new Map();
  return { async record(item) {
    const prior = records.get(item.ackId);
    if (prior) return prior.fingerprint === item.fingerprint && prior.commandId === item.commandId ? { kind: "duplicate" } : { kind: "conflict" };
    if ([...records.values()].some(x => x.commandId === item.commandId && x.leaseId === item.leaseId)) return { kind: "conflict" };
    records.set(item.ackId, item); return { kind: "accepted" };
  } };
}
const pollFields = { requestId, nonce: "nonce_abcdefghijklmnopQRST", issuedAtMs: now, expiresAtMs: now + 60000 };
const ackFields = { ackId: "ack_abcdefghijklmnopQRST", commandId: "cmd_abcdefghijklmnopQRST", leaseId: "lease_abcdefghijklmnop", clientId: "project-gmail-bridge", status: "completed", issuedAtMs: now, result: { draftId: "draft-synthetic" } };

test("WebCrypto poll signature round-trips and claims replay identifiers", async () => {
  const poll = await signPollRequest(pollFields, secret, { cryptoImpl: webcrypto });
  const store = replayStore();
  assert.equal((await verifyPollRequest(poll, { secret, nowMs: now, replayStore: store, cryptoImpl: webcrypto })).requestId, requestId);
  await assert.rejects(verifyPollRequest(poll, { secret, nowMs: now, replayStore: store, cryptoImpl: webcrypto }), /BRIDGE_REPLAY_DETECTED/);
});

test("poll rejects tampering, unknown fields, expiry and absent durable replay contract", async () => {
  const poll = await signPollRequest(pollFields, secret, { cryptoImpl: webcrypto });
  await assert.rejects(verifyPollRequest({ ...poll, clientId: "other-client" }, { secret, nowMs: now, replayStore: replayStore(), cryptoImpl: webcrypto }), /BRIDGE_POLL_PEER_INVALID/);
  await assert.rejects(verifyPollRequest({ ...poll, extra: true }, { secret, nowMs: now, replayStore: replayStore(), cryptoImpl: webcrypto }), /BRIDGE_POLL_FIELDS_INVALID/);
  await assert.rejects(verifyPollRequest(poll, { secret, nowMs: now + 60001, replayStore: replayStore(), cryptoImpl: webcrypto }), /BRIDGE_POLL_TIME_INVALID/);
  await assert.rejects(verifyPollRequest(poll, { secret, nowMs: now, cryptoImpl: webcrypto }), /BRIDGE_REPLAY_STORE_UNAVAILABLE/);
});

test("ACK records identical replay as duplicate and rejects conflicting terminal outcomes", async () => {
  const ack = await signAcknowledgement(ackFields, secret, { cryptoImpl: webcrypto });
  const store = ackStore();
  assert.equal((await verifyAcknowledgement(ack, { secret, nowMs: now, idempotencyStore: store, cryptoImpl: webcrypto })).kind, "accepted");
  assert.equal((await verifyAcknowledgement(ack, { secret, nowMs: now, idempotencyStore: store, cryptoImpl: webcrypto })).kind, "duplicate");
  const conflicting = await signAcknowledgement({ ...ackFields, status: "permanent_failure" }, secret, { cryptoImpl: webcrypto });
  await assert.rejects(verifyAcknowledgement(conflicting, { secret, nowMs: now, idempotencyStore: store, cryptoImpl: webcrypto }), /BRIDGE_ACK_CONFLICT/);
});

test("ACK rejects tampering, stale timestamps and oversized result metadata", async () => {
  const ack = await signAcknowledgement(ackFields, secret, { cryptoImpl: webcrypto });
  await assert.rejects(verifyAcknowledgement({ ...ack, status: "retryable_failure" }, { secret, nowMs: now, idempotencyStore: ackStore(), cryptoImpl: webcrypto }), /BRIDGE_SIGNATURE_INVALID/);
  await assert.rejects(verifyAcknowledgement(ack, { secret, nowMs: now + 120001, idempotencyStore: ackStore(), cryptoImpl: webcrypto }), /BRIDGE_ACK_TIME_INVALID/);
  const large = await signAcknowledgement({ ...ackFields, result: { body: "x".repeat(5000) } }, secret, { cryptoImpl: webcrypto });
  await assert.rejects(verifyAcknowledgement(large, { secret, nowMs: now, idempotencyStore: ackStore(), cryptoImpl: webcrypto }), /BRIDGE_ACK_RESULT_INVALID/);
});

test("command and batch signing use separate HMAC domains", async () => {
  const command = await signLeasedCommand({ commandId: requestId, clientId: "project-gmail-bridge", action: "PING", payload: {}, leaseId: "lease_abcdefghijklmnop", leaseExpiresAtMs: now + 30000, attempt: 1, issuedAtMs: now }, secret, { cryptoImpl: webcrypto });
  const batch = await signBatchResponse({ requestId, clientId: "project-gmail-bridge", issuedAtMs: now, commands: [command] }, secret, { cryptoImpl: webcrypto });
  assert.match(command.signature, /^[A-Za-z0-9_-]{43}$/);
  assert.match(batch.signature, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(command.signature, batch.signature);
});

test("poll signature matches the existing Node and Apps Script golden vector", async () => {
  const fields = { requestId: "request_123456789012", nonce: "nonce_123456789012", issuedAtMs: now, expiresAtMs: now + 120000 };
  const poll = await signPollRequest(fields, "golden-vector-secret-at-least-32-bytes-long", { cryptoImpl: webcrypto });
  assert.equal(poll.signature, "lnaNTgAYQRyjaykrMsu-IzwgbUelDw7mOp2ZfRE_UR4");
});

test("matches existing Node and Apps Script command, batch and ACK golden vectors", async () => {
  const goldenSecret = "golden-vector-secret-at-least-32-bytes-long";
  const command = await signLeasedCommand({ commandId: "command_123456789012", clientId: "project-gmail-bridge", action: "PING", payload: {}, leaseId: "lease_123456789012", leaseExpiresAtMs: 1800000060000, attempt: 1, issuedAtMs: now }, goldenSecret, { cryptoImpl: webcrypto });
  assert.equal(command.signature, "Qp5r_wXBkiUxEIySRsuEdlZSzekBVbWI_o_Ew8PiQ-Y");
  const batch = await signBatchResponse({ requestId: "request_123456789012", clientId: "project-gmail-bridge", issuedAtMs: now, commands: [command] }, goldenSecret, { cryptoImpl: webcrypto });
  assert.equal(batch.signature, "rjttHj01NLwaJBLjl4JBVavePZKRlwCdkkxB_bPV8o4");
  const ack = await signAcknowledgement({ ackId: "acknowledgement_1234", commandId: "command_123456789012", leaseId: "lease_123456789012", clientId: "project-gmail-bridge", status: "completed", issuedAtMs: now, result: { code: "OK" } }, goldenSecret, { cryptoImpl: webcrypto });
  assert.equal(ack.signature, "L0_PFxteFb4HgOTX3UZNhAGpfIxy8hRI6N8yQbO06vs");
});


const ownerApprovalSecret = "synthetic-owner-approval-secret-at-least-32-bytes";
async function ownerApproval({ draftId = "lead-test:" + "a".repeat(64), to = "buyer@example.com",
  subject = "Approved draft", body = "Hello, owner-approved draft.", issuedAtMs = now - 1000,
  expiresAtMs = now + 60 * 60 * 1000 } = {}) {
  const digest = new Uint8Array(await webcrypto.subtle.digest("SHA-256", new TextEncoder().encode(body)));
  const bodyHash = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
  const approval = {
    version: 1,
    draft_id: draftId,
    source_content_hash: "a".repeat(64),
    recipient: to,
    subject,
    body_sha256: bodyHash,
    approved_by: "owner-test",
    approved_at: new Date(issuedAtMs).toISOString(),
    expires_at: new Date(expiresAtMs).toISOString(),
  };
  const key = await webcrypto.subtle.importKey("raw", new TextEncoder().encode(ownerApprovalSecret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const raw = new Uint8Array(await webcrypto.subtle.sign("HMAC", key,
    new TextEncoder().encode("ABH-GMAIL-DRAFT-APPROVAL-V1\n" + canonicalize(approval))));
  const signature = Array.from(raw, byte => byte.toString(16).padStart(2, "0")).join("");
  const idDigest = new Uint8Array(await webcrypto.subtle.digest("SHA-256",
    new TextEncoder().encode(canonicalize(approval) + ":" + signature)));
  const approvalId = Array.from(idDigest, byte => byte.toString(16).padStart(2, "0")).join("").slice(0, 32);
  return { approvalId, approval, signature };
}

test("CREATE_DRAFT enqueue requires a valid persisted owner approval bound to exact content", async () => {
  const draftId = "lead-test:" + "a".repeat(64);
  const payload = { to: "buyer@example.com", subject: "Approved draft", body: "Hello, owner-approved draft." };
  const approval = await ownerApproval({ draftId, ...{ to: payload.to, subject: payload.subject, body: payload.body } });
  const idempotencyKey = approval.approvalId;
  const commandDigest = new Uint8Array(await webcrypto.subtle.digest("SHA-256",
    new TextEncoder().encode("abh-gmail-command-v1:" + idempotencyKey)));
  const commandId = Array.from(commandDigest, byte => byte.toString(16).padStart(2, "0")).join("").slice(0, 32);
  const request = await signEnqueueRequest({
    commandId, idempotencyKey, action: "CREATE_DRAFT", draftId, ownerApproval: approval, payload,
    issuedAtMs: now, expiresAtMs: now + 60_000,
  }, secret, { cryptoImpl: webcrypto });
  const verified = await verifyEnqueueRequest(request, {
    secret, ownerApprovalSecret, nowMs: now, cryptoImpl: webcrypto,
  });
  assert.equal(verified.approvalId, approval.approvalId);
  assert.equal(verified.draftId, draftId);
  await assert.rejects(verifyEnqueueRequest(request, {
    secret, nowMs: now, cryptoImpl: webcrypto,
  }), /BRIDGE_OWNER_APPROVAL_NOT_CONFIGURED/);
  await assert.rejects(verifyEnqueueRequest({ ...request, payload: { ...payload, body: payload.body + "!" } }, {
    secret, ownerApprovalSecret, nowMs: now, cryptoImpl: webcrypto,
  }), /BRIDGE_SIGNATURE_INVALID/);
  const invalidApproval = { ...request, ownerApproval: { ...approval, signature: "0".repeat(64) } };
  const resigned = await signEnqueueRequest({
    commandId, idempotencyKey, action: "CREATE_DRAFT", draftId,
    ownerApproval: invalidApproval.ownerApproval, payload,
    issuedAtMs: now, expiresAtMs: now + 60_000,
  }, secret, { cryptoImpl: webcrypto });
  await assert.rejects(verifyEnqueueRequest(resigned, {
    secret, ownerApprovalSecret, nowMs: now, cryptoImpl: webcrypto,
  }), /BRIDGE_OWNER_APPROVAL_SIGNATURE_INVALID/);
});

test("owner approval rejects expired, mismatched and tampered approval envelopes", async () => {
  const draftId = "lead-test:" + "a".repeat(64);
  const payload = { to: "buyer@example.com", subject: "Approved draft", body: "Hello, owner-approved draft." };
  const expired = await ownerApproval({ draftId, to: payload.to, subject: payload.subject, body: payload.body,
    issuedAtMs: now - 2 * 60 * 60 * 1000, expiresAtMs: now - 1000 });
  const expiredRequest = await signEnqueueRequest({
    commandId: "command_123456789012", idempotencyKey: expired.approvalId, action: "CREATE_DRAFT",
    draftId, ownerApproval: expired, payload, issuedAtMs: now, expiresAtMs: now + 60_000,
  }, secret, { cryptoImpl: webcrypto });
  await assert.rejects(verifyEnqueueRequest(expiredRequest, {
    secret, ownerApprovalSecret, nowMs: now, cryptoImpl: webcrypto,
  }), /BRIDGE_OWNER_APPROVAL_TIME_INVALID/);

  const valid = await ownerApproval({ draftId, to: payload.to, subject: payload.subject, body: payload.body });
  const mismatch = await signEnqueueRequest({
    commandId: "command_123456789012", idempotencyKey: valid.approvalId, action: "CREATE_DRAFT",
    draftId, ownerApproval: valid, payload: { ...payload, to: "other@example.com" },
    issuedAtMs: now, expiresAtMs: now + 60_000,
  }, secret, { cryptoImpl: webcrypto });
  await assert.rejects(verifyEnqueueRequest(mismatch, {
    secret, ownerApprovalSecret, nowMs: now, cryptoImpl: webcrypto,
  }), /BRIDGE_OWNER_APPROVAL_BINDING_INVALID/);
});
