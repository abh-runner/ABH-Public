import assert from "node:assert/strict";
import { test } from "vitest";
import { webcrypto } from "node:crypto";
import worker from "../src/worker.mjs";
import {
  signAcknowledgement,
  signEnqueueRequest,
  signPollRequest,
  verifyBatchResponse,
  verifyEnqueueRequest,
  canonicalize,
} from "../src/gmail_bridge_auth.mjs";

const SECRET = "test-gmail-bridge-secret-at-least-32-bytes";
const ENQUEUE_SECRET = "test-bridge-key-at-least-32-bytes-long";
const OWNER_APPROVAL_SECRET = "synthetic-owner-approval-secret-at-least-32-bytes";

function configuration(overrides = {}) {
  const calls = [];
  const enqueueRecords = new Map();
  const queueStub = {
    async fetch(input, init) {
      const url = new URL(input);
      const body = JSON.parse(init.body);
      calls.push({ path: url.pathname, body });
      if (url.pathname === "/internal/replay/claim") return Response.json({ claimed: true });
      if (url.pathname === "/internal/claim") {
        return Response.json([{
          commandId: "command_000000000001",
          action: "PING",
          payload: { purpose: "protocol-test" },
          attempt: 1,
          leaseId: "lease_000000000001",
          leaseExpiresAtMs: Date.now() + 60_000,
        }]);
      }
      if (url.pathname === "/internal/ack") return Response.json({ kind: "accepted", commandId: body.commandId });
      if (url.pathname === "/internal/enqueue") {
        const prior = enqueueRecords.get(body.idempotencyKey);
        if (prior) {
          if (prior.fingerprint !== body.fingerprint) {
            return Response.json({ error: "QUEUE_IDEMPOTENCY_CONFLICT" }, { status: 409 });
          }
          return Response.json({ kind: "duplicate", commandId: prior.commandId });
        }
        enqueueRecords.set(body.idempotencyKey, { commandId: body.commandId, fingerprint: body.fingerprint });
        return Response.json({ kind: "accepted", commandId: body.commandId });
      }
      return Response.json({ error: "QUEUE_NOT_FOUND" }, { status: 404 });
    },
  };
  const namespace = {
    idFromName(name) { return name; },
    get(id) {
      assert.equal(id, "project-gmail-bridge");
      return queueStub;
    },
  };
  return {
    calls,
    enqueueRecords,
    env: {
      GMAIL_BRIDGE_SECRET: SECRET,
      GMAIL_ENQUEUE_SECRET: ENQUEUE_SECRET,
      GMAIL_DRAFT_APPROVAL_SECRET: OWNER_APPROVAL_SECRET,
      GMAIL_COMMAND_QUEUE: namespace,
      ...overrides,
    },
  };
}

async function pollRequest(secret = SECRET) {
  const now = Date.now();
  return signPollRequest({
    requestId: "request_000000000001",
    nonce: "nonce_000000000001",
    issuedAtMs: now,
    expiresAtMs: now + 60_000,
  }, secret);
}

test("private poll route verifies HMAC, claims replay key and returns a signed queue batch", async () => {
  const { env, calls } = configuration();
  const poll = await pollRequest();
  const response = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/poll", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(poll),
  }), env);
  assert.equal(response.status, 200);
  const batch = await response.json();
  const verified = await verifyBatchResponse(batch, {
    secret: SECRET,
    expectedRequestId: poll.requestId,
  });
  assert.equal(verified.commands.length, 1);
  assert.equal(verified.commands[0].action, "PING");
  assert.deepEqual(calls.map(call => call.path), ["/internal/replay/claim", "/internal/claim"]);
});

test("private poll route rejects an invalid signature before touching the queue", async () => {
  const { env, calls } = configuration();
  const poll = await pollRequest("different-test-secret-at-least-32-bytes");
  const response = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/poll", {
    method: "POST",
    body: JSON.stringify(poll),
  }), env);
  assert.equal(response.status, 401);
  assert.deepEqual(calls, []);
});

test("private acknowledgement route verifies HMAC and persists an idempotent ACK", async () => {
  const { env, calls } = configuration();
  const ack = await signAcknowledgement({
    ackId: "ack_00000000000001",
    commandId: "command_000000000001",
    leaseId: "lease_000000000001",
    clientId: "project-gmail-bridge",
    status: "completed",
    issuedAtMs: Date.now(),
    result: { outcome: "fixture-completed" },
  }, SECRET);
  const response = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/ack", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(ack),
  }), env);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {
    kind: "accepted",
    commandId: "command_000000000001",
    status: "completed",
  });
  assert.deepEqual(calls.map(call => call.path), ["/internal/ack"]);
  assert.equal(calls[0].body.status, "completed");
});

test("enqueue and poll/ack credentials are isolated from one another", async () => {
  const { env } = configuration();
  const poll = await pollRequest();
  const enqueue = await enqueueEnvelope();

  const enqueueOnly = { ...env };
  delete enqueueOnly.GMAIL_BRIDGE_SECRET;
  const pollResponse = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/poll", {
    method: "POST", body: JSON.stringify(poll),
  }), enqueueOnly);
  assert.equal(pollResponse.status, 503);

  const bridgeOnly = { ...env };
  delete bridgeOnly.GMAIL_ENQUEUE_SECRET;
  const enqueueResponse = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/enqueue", {
    method: "POST", body: JSON.stringify(enqueue),
  }), bridgeOnly);
  assert.equal(enqueueResponse.status, 503);

  const noOwnerVerifier = { ...env };
  delete noOwnerVerifier.GMAIL_DRAFT_APPROVAL_SECRET;
  const approvalResponse = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/enqueue", {
    method: "POST", body: JSON.stringify(enqueue),
  }), noOwnerVerifier);
  assert.equal(approvalResponse.status, 503);
});

test("private bridge routes fail closed when the secret or queue binding is absent", async () => {
  const missingSecret = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/poll", {
    method: "POST", body: "{}",
  }), { GMAIL_COMMAND_QUEUE: configuration().env.GMAIL_COMMAND_QUEUE });
  assert.equal(missingSecret.status, 503);

  const missingQueue = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/poll", {
    method: "POST", body: "{}",
  }), { GMAIL_BRIDGE_SECRET: SECRET });
  assert.equal(missingQueue.status, 503);
});

test("private bridge routes enforce POST and bounded JSON requests", async () => {
  const { env } = configuration();
  const wrongMethod = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/poll"), env);
  assert.equal(wrongMethod.status, 405);

  const tooLarge = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/poll", {
    method: "POST",
    body: " ".repeat(24 * 1024 + 1),
  }), env);
  assert.equal(tooLarge.status, 413);

  const malformed = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/poll", {
    method: "POST",
    body: "{",
  }), env);
  assert.equal(malformed.status, 400);
});

async function makeOwnerApproval({ draftId, payload, issuedAtMs = Date.now() - 1000 } = {}) {
  const digest = new Uint8Array(await webcrypto.subtle.digest("SHA-256", new TextEncoder().encode(payload.body)));
  const bodyHash = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
  const approval = { version: 1, draft_id: draftId, source_content_hash: "a".repeat(64),
    recipient: payload.to, subject: payload.subject, body_sha256: bodyHash, approved_by: "owner-test",
    approved_at: new Date(issuedAtMs).toISOString(), expires_at: new Date(issuedAtMs + 6 * 60 * 60 * 1000).toISOString() };
  const key = await webcrypto.subtle.importKey("raw", new TextEncoder().encode(OWNER_APPROVAL_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const raw = new Uint8Array(await webcrypto.subtle.sign("HMAC", key,
    new TextEncoder().encode("ABH-GMAIL-DRAFT-APPROVAL-V1\n" + canonicalize(approval))));
  const signature = Array.from(raw, byte => byte.toString(16).padStart(2, "0")).join("");
  const idDigest = new Uint8Array(await webcrypto.subtle.digest("SHA-256",
    new TextEncoder().encode(canonicalize(approval) + ":" + signature)));
  const approvalId = Array.from(idDigest, byte => byte.toString(16).padStart(2, "0")).join("").slice(0, 32);
  return { approvalId, approval, signature };
}

async function enqueueEnvelope(secret = ENQUEUE_SECRET, overrides = {}) {
  const now = Date.now();
  const payload = overrides.payload ?? { to: "buyer@example.com", subject: "ABH draft test", body: "Draft only." };
  const draftId = overrides.draftId ?? "lead-worker:" + "a".repeat(64);
  const action = overrides.action ?? "CREATE_DRAFT";
  if (action !== "CREATE_DRAFT") return signEnqueueRequest({
    commandId: "command_000000000002", idempotencyKey: "idem_000000000000001", action, payload,
    issuedAtMs: now, expiresAtMs: now + 60_000, ...overrides,
  }, secret);
  const ownerApproval = overrides.ownerApproval ?? await makeOwnerApproval({ draftId, payload });
  const idempotencyKey = ownerApproval.approvalId;
  const digest = new Uint8Array(await webcrypto.subtle.digest("SHA-256",
    new TextEncoder().encode("abh-gmail-command-v1:" + idempotencyKey)));
  const commandId = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("").slice(0, 32);
  return signEnqueueRequest({ commandId, idempotencyKey, action, draftId, ownerApproval, payload,
    issuedAtMs: now, expiresAtMs: now + 60_000, ...overrides }, secret);
}

test("Python producer HMAC and persisted owner approval match the cross-runtime golden vector", async () => {
  const envelope = {
    v: 1, type: "ENQUEUE", issuer: "abh-enqueue-producer", audience: "abh-command-queue",
    clientId: "abh-command-producer", commandId: "459890a586c1047dd93d1321dfa37496",
    idempotencyKey: "d0f7b216deb6f81634c02cee1e30c08e", action: "CREATE_DRAFT",
    draftId: "lead-test:35f411ea99c43ea9403304897d5df0df278f6690f4a5007b6137fc178d586c1e",
    ownerApproval: {
      approvalId: "d0f7b216deb6f81634c02cee1e30c08e",
      approval: {
        version: 1,
        draft_id: "lead-test:35f411ea99c43ea9403304897d5df0df278f6690f4a5007b6137fc178d586c1e",
        source_content_hash: "35f411ea99c43ea9403304897d5df0df278f6690f4a5007b6137fc178d586c1e",
        recipient: "buyer@example.com", subject: "Approved draft",
        body_sha256: "b31b68fbb22b386bcfb7f01aed5ae21c0c9bd4170651b5374d593cf16e151fb1",
        approved_by: "owner-test", approved_at: "2027-01-15T07:59:00+00:00", expires_at: "2027-01-15T13:59:00+00:00",
      },
      signature: "4eb7153cb4bec40fe755903857e8075657b1975d8832c99dbb05256f1375012e",
    },
    payload: { to: "buyer@example.com", subject: "Approved draft", body: "Hello, this is a draft for owner review." },
    issuedAtMs: 1_800_000_000_000, expiresAtMs: 1_800_000_120_000,
    signature: "SJuGrjdG51kdL819sh2VfrDzL4XasPoC-0NsZm2_-GA",
  };
  const verified = await verifyEnqueueRequest(envelope, {
    secret: ENQUEUE_SECRET, ownerApprovalSecret: "test-owner-approval-key-at-least-32-bytes",
    nowMs: 1_800_000_000_000,
  });
  assert.equal(verified.commandId, envelope.commandId);
  assert.equal(verified.approvalId, envelope.ownerApproval.approvalId);
  assert.equal(verified.draftId, envelope.draftId);
  assert.match(verified.fingerprint, /^[a-f0-9]{64}$/);
});
test("private enqueue route authenticates and forwards a constrained idempotent draft command", async () => {
  const { env, calls } = configuration();
  const envelope = await enqueueEnvelope();
  const response = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/enqueue", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(envelope),
  }), env);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {
    kind: "accepted",
    commandId: envelope.commandId,
  });
  assert.deepEqual(calls.map(call => call.path), ["/internal/enqueue"]);
  assert.equal(calls[0].body.idempotencyKey, envelope.idempotencyKey);
  assert.match(calls[0].body.fingerprint, /^[a-f0-9]{64}$/);
  assert.equal(calls[0].body.action, "CREATE_DRAFT");
});

test("private enqueue route treats a timestamp-refreshed retry as an idempotent duplicate", async () => {
  const { env, calls, enqueueRecords } = configuration();
  const first = await enqueueEnvelope();
  const firstResponse = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/enqueue", {
    method: "POST", body: JSON.stringify(first),
  }), env);
  assert.equal(firstResponse.status, 200);
  assert.equal((await firstResponse.json()).kind, "accepted");

  const retryNow = Date.now() + 1000;
  const retry = await enqueueEnvelope(ENQUEUE_SECRET, {
    ownerApproval: first.ownerApproval,
    draftId: first.draftId,
    payload: first.payload,
    issuedAtMs: retryNow,
    expiresAtMs: retryNow + 60_000,
  });
  const retryResponse = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/enqueue", {
    method: "POST", body: JSON.stringify(retry),
  }), env);
  assert.equal(retryResponse.status, 200);
  assert.equal((await retryResponse.json()).kind, "duplicate");
  assert.equal(enqueueRecords.size, 1);
  assert.equal(calls[0].body.fingerprint, calls[1].body.fingerprint);
});

test("private enqueue route rejects changed content against the persisted owner approval", async () => {
  const { env, calls } = configuration();
  const first = await enqueueEnvelope();
  const firstResponse = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/enqueue", {
    method: "POST", body: JSON.stringify(first),
  }), env);
  assert.equal(firstResponse.status, 200);

  const changed = await enqueueEnvelope(ENQUEUE_SECRET, {
    ownerApproval: first.ownerApproval,
    draftId: first.draftId,
    payload: { to: "buyer@example.com", subject: "Changed draft", body: "Different body." },
  });
  const conflict = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/enqueue", {
    method: "POST", body: JSON.stringify(changed),
  }), env);
  assert.equal(conflict.status, 400);
  assert.deepEqual(await conflict.json(), { error: "BRIDGE_OWNER_APPROVAL_BINDING_INVALID" });
  assert.equal(calls.length, 1);
});

test("private enqueue route rejects an invalid signature before touching the queue", async () => {
  const { env, calls } = configuration();
  const envelope = await enqueueEnvelope("different-enqueue-secret-at-least-32-bytes");
  const response = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/enqueue", {
    method: "POST",
    body: JSON.stringify(envelope),
  }), env);
  assert.equal(response.status, 401);
  assert.deepEqual(calls, []);
});

test("private enqueue route rejects unapproved draft fields and unsupported actions", async () => {
  const { env, calls } = configuration();
  const invalidDraft = await enqueueEnvelope(ENQUEUE_SECRET, {
    payload: { to: "buyer@example.com", subject: "Draft", body: "Body", bcc: "other@example.com" },
  });
  const badDraftResponse = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/enqueue", {
    method: "POST", body: JSON.stringify(invalidDraft),
  }), env);
  assert.equal(badDraftResponse.status, 400);

  const unsupported = await enqueueEnvelope(ENQUEUE_SECRET, {
    action: "SEND",
    payload: { to: "buyer@example.com", subject: "Do not send", body: "No send." },
  });
  const badActionResponse = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/enqueue", {
    method: "POST", body: JSON.stringify(unsupported),
  }), env);
  assert.equal(badActionResponse.status, 400);
  assert.deepEqual(calls, []);
});

test("unknown paths remain unavailable", async () => {
  const { env } = configuration();
  const response = await worker.fetch(new Request("https://adapter.example.workers.dev/internal/bridge/send", {
    method: "POST",
    body: "{}",
  }), env);
  assert.equal(response.status, 404);
});
