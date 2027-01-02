import { describe, expect, it } from "vitest";
import { webcrypto } from "node:crypto";
import { env } from "cloudflare:workers";
import worker from "../src/worker.mjs";
import {
  signAcknowledgement,
  signEnqueueRequest,
  signPollRequest,
  verifyBatchResponse,
  canonicalize,
} from "../src/gmail_bridge_auth.mjs";

const BRIDGE_SECRET = "synthetic-worker-queue-bridge-secret-32-bytes";
const ENQUEUE_SECRET = "synthetic-worker-queue-enqueue-secret-32-bytes";
const OWNER_APPROVAL_SECRET = "synthetic-worker-owner-approval-secret-32-bytes";
const BASE = "https://gmail-adapter.integration.test";

function testEnv(label) {
  const namespace = env.GMAIL_COMMAND_QUEUE;
  const binding = {
    idFromName(name) { return namespace.idFromName(label + ":" + name); },
    get(id) { return namespace.get(id); },
  };
  return {
    GMAIL_BRIDGE_SECRET: BRIDGE_SECRET,
    GMAIL_ENQUEUE_SECRET: ENQUEUE_SECRET,
    GMAIL_DRAFT_APPROVAL_SECRET: OWNER_APPROVAL_SECRET,
    GMAIL_COMMAND_QUEUE: binding,
  };
}

function queueStub(environment) {
  const namespace = environment.GMAIL_COMMAND_QUEUE;
  return namespace.get(namespace.idFromName("project-gmail-bridge"));
}

function id(prefix) {
  return prefix + "_" + crypto.randomUUID().replaceAll("-", "_");
}

async function post(environment, path, payload) {
  const response = await worker.fetch(new Request(BASE + path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  }), environment);
  return { status: response.status, body: await response.json() };
}

async function enqueueDraft(environment) {
  const now = Date.now();
  const draftId = "lead-worker:" + "b".repeat(64);
  const payload = { to: "buyer@example.com", subject: "Queue integration", body: "Synthetic test only." };
  const digest = new Uint8Array(await webcrypto.subtle.digest("SHA-256", new TextEncoder().encode(payload.body)));
  const bodyHash = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
  const approval = {
    version: 1, draft_id: draftId, source_content_hash: "b".repeat(64), recipient: payload.to,
    subject: payload.subject, body_sha256: bodyHash, approved_by: "owner-test",
    approved_at: new Date(now - 1000).toISOString(), expires_at: new Date(now + 60 * 60 * 1000).toISOString(),
  };
  const key = await webcrypto.subtle.importKey("raw", new TextEncoder().encode(OWNER_APPROVAL_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const raw = new Uint8Array(await webcrypto.subtle.sign("HMAC", key,
    new TextEncoder().encode("ABH-GMAIL-DRAFT-APPROVAL-V1\n" + canonicalize(approval))));
  const signature = Array.from(raw, byte => byte.toString(16).padStart(2, "0")).join("");
  const idDigest = new Uint8Array(await webcrypto.subtle.digest("SHA-256",
    new TextEncoder().encode(canonicalize(approval) + ":" + signature)));
  const approvalId = Array.from(idDigest, byte => byte.toString(16).padStart(2, "0")).join("").slice(0, 32);
  const commandDigest = new Uint8Array(await webcrypto.subtle.digest("SHA-256",
    new TextEncoder().encode("abh-gmail-command-v1:" + approvalId)));
  const commandId = Array.from(commandDigest, byte => byte.toString(16).padStart(2, "0")).join("").slice(0, 32);
  const envelope = await signEnqueueRequest({
    commandId, idempotencyKey: approvalId, action: "CREATE_DRAFT", draftId,
    ownerApproval: { approvalId, approval, signature }, payload,
    issuedAtMs: now, expiresAtMs: now + 60_000,
  }, ENQUEUE_SECRET);
  const result = await post(environment, "/internal/bridge/enqueue", envelope);
  expect(result.status).toBe(200);
  expect(result.body.kind).toBe("accepted");
  return result.body.commandId;
}

async function pollOne(environment) {
  const now = Date.now();
  const request = await signPollRequest({
    requestId: id("request"),
    nonce: id("nonce"),
    issuedAtMs: now,
    expiresAtMs: now + 60_000,
  }, BRIDGE_SECRET);
  const result = await post(environment, "/internal/bridge/poll", request);
  expect(result.status).toBe(200);
  const batch = await verifyBatchResponse(result.body, {
    secret: BRIDGE_SECRET,
    expectedRequestId: request.requestId,
  });
  return batch.commands;
}

describe("actual private Worker routes + SQLite Durable Object queue", () => {
  it("persists duplicate signed ACKs idempotently through Worker routes and terminalizes the command", async () => {
    const environment = testEnv("worker-ack-" + crypto.randomUUID());
    const commandId = await enqueueDraft(environment);
    const [command] = await pollOne(environment);
    expect(command.commandId).toBe(commandId);

    const fields = {
      ackId: id("ack"),
      commandId: command.commandId,
      leaseId: command.leaseId,
      clientId: "project-gmail-bridge",
      status: "completed",
      issuedAtMs: Date.now(),
      result: { code: "SYNTHETIC_COMPLETED" },
    };
    const ack = await signAcknowledgement(fields, BRIDGE_SECRET);
    const first = await post(environment, "/internal/bridge/ack", ack);
    const duplicate = await post(environment, "/internal/bridge/ack", ack);
    expect(first.status).toBe(200);
    expect(first.body).toMatchObject({ kind: "accepted", commandId, status: "completed" });
    expect(duplicate.status).toBe(200);
    expect(duplicate.body).toMatchObject({ kind: "duplicate", commandId, status: "completed" });

    const conflictAck = await signAcknowledgement({ ...fields, status: "permanent_failure" }, BRIDGE_SECRET);
    const conflict = await post(environment, "/internal/bridge/ack", conflictAck);
    expect(conflict.status).toBe(409);
    expect(conflict.body).toEqual({ error: "BRIDGE_ACK_CONFLICT" });

    const empty = await pollOne(environment);
    expect(empty).toHaveLength(0);
  });

  it("maps an expired lease ACK to HTTP 409 and allows a fresh lease", async () => {
    const environment = testEnv("worker-stale-" + crypto.randomUUID());
    const commandId = await enqueueDraft(environment);
    const stub = queueStub(environment);
    const claimedAt = Date.now();
    const claimResponse = await stub.fetch("https://queue.test/internal/claim", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ nowMs: claimedAt, leaseMs: 1, batchSize: 1 }),
    });
    expect(claimResponse.status).toBe(200);
    const [command] = await claimResponse.json();
    expect(command.commandId).toBe(commandId);

    await new Promise(resolve => setTimeout(resolve, 5));
    const staleAck = await signAcknowledgement({
      ackId: id("ack"),
      commandId: command.commandId,
      leaseId: command.leaseId,
      clientId: "project-gmail-bridge",
      status: "completed",
      issuedAtMs: Date.now(),
      result: { code: "LATE_ACK" },
    }, BRIDGE_SECRET);
    const rejected = await post(environment, "/internal/bridge/ack", staleAck);
    expect(rejected.status).toBe(409);
    expect(rejected.body).toEqual({ error: "BRIDGE_ACK_STALE_LEASE" });

    const reclaimResponse = await stub.fetch("https://queue.test/internal/claim", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ nowMs: Date.now(), leaseMs: 60_000, batchSize: 1 }),
    });
    const [reclaimed] = await reclaimResponse.json();
    expect(reclaimed.commandId).toBe(commandId);
    expect(reclaimed.attempt).toBe(2);
    expect(reclaimed.leaseId).not.toBe(command.leaseId);
  });
});
