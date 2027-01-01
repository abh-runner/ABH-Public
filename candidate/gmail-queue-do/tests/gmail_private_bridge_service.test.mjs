import { describe, expect, it } from "vitest";
import { env } from "cloudflare:workers";
import {
  signPollRequest,
  signAcknowledgement,
  verifyBatchResponse,
} from "../src/gmail_bridge_auth.mjs";
import { createGmailPrivateBridgeService } from "../src/gmail_private_bridge_service.mjs";

const SECRET = "synthetic-private-bridge-secret-with-32-bytes-minimum";
const NOW = 1_800_000_000_000;

function newQueue() {
  const id = env.GMAIL_COMMAND_QUEUE.idFromName("private-bridge-test-" + crypto.randomUUID());
  return env.GMAIL_COMMAND_QUEUE.get(id);
}
function id(prefix) { return prefix + "_" + crypto.randomUUID().replaceAll("-", "_"); }
async function post(stub, path, body) {
  const response = await stub.fetch("https://queue.test" + path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}
async function enqueue(stub, count = 1) {
  for (let index = 0; index < count; index += 1) {
    await post(stub, "/internal/enqueue", {
      commandId: id("command"),
      idempotencyKey: id("idempotency"),
      fingerprint: id("fingerprint"),
      action: "PING",
      payload: {},
      nowMs: NOW,
    });
  }
}
async function makePoll(overrides = {}) {
  return signPollRequest({
    requestId: id("request"),
    nonce: id("nonce"),
    issuedAtMs: NOW,
    expiresAtMs: NOW + 120_000,
    ...overrides,
  }, SECRET);
}

describe("private Gmail poll/ACK service", () => {
  it("authenticates poll before queue access, atomically claims replay IDs, and returns a signed batch", async () => {
    const stub = newQueue();
    await enqueue(stub, 2);
    const service = createGmailPrivateBridgeService({ queueStub: stub, secret: SECRET, now: () => NOW });
    const poll = await makePoll();

    const batch = await service.handlePoll(poll);
    const verified = await verifyBatchResponse(batch, {
      secret: SECRET,
      nowMs: NOW,
      expectedRequestId: poll.requestId,
    });
    expect(verified.commands).toHaveLength(2);
    expect(verified.commands.every(command => command.action === "PING")).toBe(true);
    await expect(service.handlePoll(poll)).rejects.toMatchObject({ code: "BRIDGE_REPLAY_DETECTED" });
  });

  it("rejects an invalid poll signature before making any Durable Object call", async () => {
    const calls = [];
    const queueStub = { async fetch(url) { calls.push(url); throw new Error("SHOULD_NOT_BE_CALLED"); } };
    const service = createGmailPrivateBridgeService({ queueStub, secret: SECRET, now: () => NOW });
    const poll = await makePoll();
    await expect(service.handlePoll({ ...poll, nonce: id("nonce") })).rejects.toMatchObject({ code: "BRIDGE_SIGNATURE_INVALID" });
    expect(calls).toHaveLength(0);
  });

  it("caps poll responses at five commands", async () => {
    const stub = newQueue();
    await enqueue(stub, 7);
    const service = createGmailPrivateBridgeService({ queueStub: stub, secret: SECRET, now: () => NOW });
    const poll = await makePoll();
    const batch = await service.handlePoll(poll);
    const verified = await verifyBatchResponse(batch, { secret: SECRET, nowMs: NOW, expectedRequestId: poll.requestId });
    expect(verified.commands).toHaveLength(5);
  });

  it("verifies ACK HMAC and delegates atomic terminal state to the lease-fenced queue", async () => {
    const stub = newQueue();
    await enqueue(stub);
    const service = createGmailPrivateBridgeService({ queueStub: stub, secret: SECRET, now: () => NOW });
    const poll = await makePoll();
    const batch = await service.handlePoll(poll);
    const [command] = batch.commands;
    const ack = await signAcknowledgement({
      ackId: id("ack"),
      commandId: command.commandId,
      leaseId: command.leaseId,
      clientId: "project-gmail-bridge",
      status: "completed",
      issuedAtMs: NOW,
      result: { code: "OK" },
    }, SECRET);
    expect((await service.handleAcknowledgement(ack)).kind).toBe("accepted");
    expect((await service.handleAcknowledgement(ack)).kind).toBe("duplicate");
    const conflicting = await signAcknowledgement({ ackId: ack.ackId, commandId: ack.commandId, leaseId: ack.leaseId, clientId: ack.clientId, status: "permanent_failure", issuedAtMs: NOW, result: ack.result }, SECRET);
    await expect(service.handleAcknowledgement(conflicting)).rejects.toMatchObject({ code: "QUEUE_ACK_CONFLICT" });
    expect(await post(stub, "/internal/claim", { nowMs: NOW + 1, leaseMs: 60_000, batchSize: 5 })).toEqual({ status: 200, body: [] });
  });

  it("rejects an ACK after its lease expires even when its HMAC and ACK timestamp are valid", async () => {
    const stub = newQueue();
    await enqueue(stub);
    let clock = NOW;
    const service = createGmailPrivateBridgeService({ queueStub: stub, secret: SECRET, now: () => clock, leaseMs: 1_000 });
    const poll = await makePoll();
    const batch = await service.handlePoll(poll);
    const [command] = batch.commands;
    clock = command.leaseExpiresAtMs;
    const ack = await signAcknowledgement({
      ackId: id("ack"),
      commandId: command.commandId,
      leaseId: command.leaseId,
      clientId: "project-gmail-bridge",
      status: "completed",
      issuedAtMs: NOW + 500,
      result: { code: "OK" },
    }, SECRET);
    await expect(service.handleAcknowledgement(ack)).rejects.toMatchObject({ code: "QUEUE_ACK_STALE_LEASE" });
  });
});
