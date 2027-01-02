import {
  signLeasedCommand,
  signBatchResponse,
  verifyPollRequest,
  verifyAcknowledgement,
  verifyEnqueueRequest,
} from "./gmail_bridge_auth.mjs";

const CLIENT_ID = "project-gmail-bridge";
const MAX_BATCH = 5;
const DEFAULT_LEASE_MS = 60_000;
const MAX_LEASE_MS = 5 * 60 * 1000;

function fail(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function validNow(nowMs) {
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) throw fail("BRIDGE_CLOCK_INVALID");
  return nowMs;
}

/**
 * Build the private bridge service around an already-selected Durable Object
 * stub. This module deliberately does not register a Worker route or select a
 * namespace identity; its caller must keep it behind the private HMAC boundary.
 */
export function createGmailPrivateBridgeService({
  queueStub,
  secret,
  ownerApprovalSecret,
  cryptoImpl = globalThis.crypto,
  now = () => Date.now(),
  leaseMs = DEFAULT_LEASE_MS,
} = {}) {
  if (!queueStub || typeof queueStub.fetch !== "function") throw fail("BRIDGE_QUEUE_UNAVAILABLE");
  if (typeof secret !== "string" || new TextEncoder().encode(secret).byteLength < 32) throw fail("BRIDGE_SECRET_INVALID");
  if (typeof now !== "function") throw fail("BRIDGE_CLOCK_INVALID");
  if (!Number.isInteger(leaseMs) || leaseMs < 1 || leaseMs > MAX_LEASE_MS) throw fail("BRIDGE_LEASE_CONFIG_INVALID");

  async function queueCall(path, body) {
    const response = await queueStub.fetch("https://gmail-queue.internal" + path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    let result;
    try { result = await response.json(); } catch { throw fail("BRIDGE_QUEUE_RESPONSE_INVALID"); }
    if (!response.ok) throw fail(typeof result?.error === "string" ? result.error : "BRIDGE_QUEUE_REQUEST_FAILED");
    return result;
  }

  async function handlePoll(pollRequest) {
    const nowMs = validNow(now());
    const replayStore = {
      async claim({ nonce, requestId, expiresAtMs }) {
        const result = await queueCall("/internal/replay/claim", { nonce, requestId, expiresAtMs, nowMs });
        return result?.claimed === true;
      },
    };
    const verified = await verifyPollRequest(pollRequest, { secret, nowMs, replayStore, cryptoImpl });
    const claimed = await queueCall("/internal/claim", { nowMs, leaseMs, batchSize: MAX_BATCH });
    if (!Array.isArray(claimed) || claimed.length > MAX_BATCH) throw fail("BRIDGE_QUEUE_BATCH_INVALID");
    const issuedAtMs = validNow(now());
    const commands = await Promise.all(claimed.map(command => signLeasedCommand({
      commandId: command.commandId,
      clientId: CLIENT_ID,
      action: command.action,
      payload: command.payload,
      leaseId: command.leaseId,
      leaseExpiresAtMs: command.leaseExpiresAtMs,
      attempt: command.attempt,
      issuedAtMs,
    }, secret, { cryptoImpl })));
    return signBatchResponse({
      requestId: verified.requestId,
      clientId: CLIENT_ID,
      issuedAtMs,
      commands,
    }, secret, { cryptoImpl });
  }

  async function handleEnqueue(envelope) {
    const nowMs = validNow(now());
    const verified = await verifyEnqueueRequest(envelope, { secret, ownerApprovalSecret, nowMs, cryptoImpl });
    const result = await queueCall("/internal/enqueue", {
      commandId: verified.commandId,
      idempotencyKey: verified.idempotencyKey,
      fingerprint: verified.fingerprint,
      action: verified.action,
      payload: verified.payload,
      nowMs,
    });
    if (!result || !["accepted", "duplicate"].includes(result.kind) ||
        result.commandId !== verified.commandId) throw fail("BRIDGE_ENQUEUE_RESPONSE_INVALID");
    return Object.freeze({ kind: result.kind, commandId: result.commandId });
  }

  async function handleAcknowledgement(ack) {
    const nowMs = validNow(now());
    const idempotencyStore = {
      async record(item) {
        return queueCall("/internal/ack", {
          ...item,
          result: ack.result,
          nowMs,
        });
      },
    };
    return verifyAcknowledgement(ack, { secret, nowMs, idempotencyStore, cryptoImpl });
  }

  return Object.freeze({ handleEnqueue, handlePoll, handleAcknowledgement });
}
