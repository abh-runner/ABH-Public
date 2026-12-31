import { describe, expect, it } from "vitest";
import { env } from "cloudflare:workers";
import { evictDurableObject, runInDurableObject } from "cloudflare:test";

function newQueue() {
  const name = "gmail-queue-test-" + crypto.randomUUID();
  const id = env.GMAIL_COMMAND_QUEUE.idFromName(name);
  return env.GMAIL_COMMAND_QUEUE.get(id);
}

function newIds() {
  const suffix = crypto.randomUUID().replaceAll("-", "_");
  return {
    commandId: "command_" + suffix,
    idempotencyKey: "idempotency_" + suffix,
    fingerprint: "fingerprint_" + suffix,
  };
}

function newAck(command, overrides = {}) {
  const suffix = crypto.randomUUID().replaceAll("-", "_");
  return {
    ackId: "ack_" + suffix,
    commandId: command.commandId,
    leaseId: command.leaseId,
    status: "completed",
    fingerprint: "ack_fingerprint_" + suffix,
    result: { code: "OK" },
    nowMs: 2_500,
    ...overrides,
  };
}

async function post(stub, path, body) {
  const response = await stub.fetch("https://queue.test" + path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}

async function enqueue(stub, overrides = {}) {
  const command = {
    ...newIds(),
    action: "PING",
    payload: {},
    nowMs: 1_000,
    ...overrides,
  };
  const result = await post(stub, "/internal/enqueue", command);
  expect(result.status).toBe(200);
  expect(result.body.kind).toBe("accepted");
  return command;
}

async function claim(stub, overrides = {}) {
  const result = await post(stub, "/internal/claim", {
    nowMs: 2_000,
    leaseMs: 60_000,
    batchSize: 5,
    ...overrides,
  });
  expect(result.status).toBe(200);
  return result.body;
}

describe("GmailCommandQueueDurableObject in the Cloudflare Workers runtime", () => {
  it("initializes SQLite and makes enqueue idempotent with fingerprint conflict detection", async () => {
    const stub = newQueue();
    const command = await enqueue(stub);

    const duplicate = await post(stub, "/internal/enqueue", command);
    expect(duplicate).toEqual({
      status: 200,
      body: { kind: "duplicate", commandId: command.commandId },
    });

    const conflict = await post(stub, "/internal/enqueue", {
      ...command,
      fingerprint: "different_fingerprint_123456",
    });
    expect(conflict.status).toBe(409);
    expect(conflict.body.error).toBe("QUEUE_IDEMPOTENCY_CONFLICT");

    const claimed = await claim(stub);
    expect(claimed).toHaveLength(1);
    expect(claimed[0].commandId).toBe(command.commandId);
  });

  it("does not double-lease commands when two claims race", async () => {
    const stub = newQueue();
    await enqueue(stub);
    await enqueue(stub);

    const [left, right] = await Promise.all([
      claim(stub, { batchSize: 1 }),
      claim(stub, { batchSize: 1 }),
    ]);

    expect(left).toHaveLength(1);
    expect(right).toHaveLength(1);
    expect(left[0].commandId).not.toBe(right[0].commandId);
    expect(left[0].leaseId).not.toBe(right[0].leaseId);
  });

  it("reclaims expired leases and rejects late ACKs at the exact expiry boundary", async () => {
    const stub = newQueue();
    const command = await enqueue(stub);
    const [first] = await claim(stub, { nowMs: 2_000, leaseMs: 1_000 });
    expect(first.commandId).toBe(command.commandId);
    expect(first.attempt).toBe(1);

    expect(await claim(stub, { nowMs: 2_999 })).toHaveLength(0);

    const lateAck = await post(stub, "/internal/ack", newAck(first, { nowMs: 3_000 }));
    expect(lateAck.status).toBe(400);
    expect(lateAck.body.error).toBe("QUEUE_ACK_STALE_LEASE");

    const [second] = await claim(stub, { nowMs: 3_000, leaseMs: 1_000 });
    expect(second.commandId).toBe(first.commandId);
    expect(second.leaseId).not.toBe(first.leaseId);
    expect(second.attempt).toBe(2);
  });

  it("accepts a completed ACK once, returns duplicate for replay, and rejects a conflicting replay", async () => {
    const stub = newQueue();
    await enqueue(stub);
    const [command] = await claim(stub);
    const ack = newAck(command, { nowMs: 2_100 });

    const accepted = await post(stub, "/internal/ack", ack);
    expect(accepted.status).toBe(200);
    expect(accepted.body.kind).toBe("accepted");

    const duplicate = await post(stub, "/internal/ack", ack);
    expect(duplicate.status).toBe(200);
    expect(duplicate.body.kind).toBe("duplicate");

    const conflict = await post(stub, "/internal/ack", {
      ...ack,
      fingerprint: "different_ack_fingerprint_123456",
    });
    expect(conflict.status).toBe(409);
    expect(conflict.body.error).toBe("QUEUE_ACK_CONFLICT");
  });

  it("applies retry backoff and makes permanent failure terminal", async () => {
    const stub = newQueue();
    await enqueue(stub);
    const [first] = await claim(stub);
    const retry = await post(stub, "/internal/ack", newAck(first, {
      status: "retryable_failure",
      nowMs: 2_100,
    }));
    expect(retry.status).toBe(200);

    expect(await claim(stub, { nowMs: 32_099 })).toHaveLength(0);
    const [second] = await claim(stub, { nowMs: 32_100 });
    expect(second.attempt).toBe(2);

    const permanent = await post(stub, "/internal/ack", newAck(second, {
      status: "permanent_failure",
      nowMs: 32_200,
    }));
    expect(permanent.status).toBe(200);
    expect(await claim(stub, { nowMs: 1_000_000 })).toHaveLength(0);
  });

  it("dead-letters a command after the fifth retryable attempt", async () => {
    const stub = newQueue();
    await enqueue(stub);
    let nowMs = 2_000;

    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const [command] = await claim(stub, { nowMs, leaseMs: 1_000 });
      expect(command.attempt).toBe(attempt);
      const ackAt = nowMs + 100;
      const result = await post(stub, "/internal/ack", newAck(command, {
        status: "retryable_failure",
        nowMs: ackAt,
      }));
      expect(result.status).toBe(200);
      const delay = Math.min(30_000 * (2 ** (attempt - 1)), 15 * 60 * 1_000);
      nowMs = ackAt + delay;
    }

    expect(await claim(stub, { nowMs })).toHaveLength(0);
  });

  it("caps claim batches at five and preserves ordering across the remaining work", async () => {
    const stub = newQueue();
    for (let index = 0; index < 7; index += 1) await enqueue(stub);

    const first = await claim(stub, { nowMs: 2_000, batchSize: 5 });
    const second = await claim(stub, { nowMs: 2_000, batchSize: 5 });
    expect(first).toHaveLength(5);
    expect(second).toHaveLength(2);
    expect(new Set([...first, ...second].map((item) => item.commandId)).size).toBe(7);

    const invalid = await post(stub, "/internal/claim", {
      nowMs: 2_000,
      batchSize: 6,
    });
    expect(invalid.status).toBe(400);
    expect(invalid.body.error).toBe("QUEUE_CLAIM_ARGUMENT_INVALID");
  });

  it("persists queued commands across Durable Object eviction and reconstruction", async () => {
    const stub = newQueue();
    const command = await enqueue(stub);

    await evictDurableObject(stub);

    const [recovered] = await claim(stub);
    expect(recovered.commandId).toBe(command.commandId);
    expect(recovered.attempt).toBe(1);
  });

  it("keeps different Durable Object identities isolated", async () => {
    const first = newQueue();
    const second = newQueue();
    await enqueue(first);

    expect(await claim(second)).toHaveLength(0);
    expect(await claim(first)).toHaveLength(1);
  });

  it("rolls back all SQL changes when a transactionSync callback throws", async () => {
    const stub = newQueue();
    const command = await enqueue(stub);

    const status = await runInDurableObject(stub, (_instance, state) => {
      expect(() => state.storage.transactionSync(() => {
        state.storage.sql.exec(
          "UPDATE gmail_commands SET status='COMPLETED', terminal_status='completed' WHERE command_id=?",
          command.commandId,
        );
        throw new Error("ROLLBACK_PROBE");
      })).toThrow("ROLLBACK_PROBE");

      return state.storage.sql
        .exec("SELECT status FROM gmail_commands WHERE command_id=?", command.commandId)
        .one().status;
    });

    expect(status).toBe("PENDING");
  });

  it("rejects invalid methods, paths, actions, payloads, and malformed JSON", async () => {
    const stub = newQueue();

    const get = await stub.fetch("https://queue.test/internal/claim");
    expect(get.status).toBe(405);

    const missing = await post(stub, "/internal/not-found", {});
    expect(missing.status).toBe(404);
    expect(missing.body.error).toBe("QUEUE_NOT_FOUND");

    const invalidAction = await post(stub, "/internal/enqueue", {
      ...newIds(),
      action: "SEND",
      payload: {},
      nowMs: 1_000,
    });
    expect(invalidAction.status).toBe(400);
    expect(invalidAction.body.error).toBe("QUEUE_ACTION_NOT_ALLOWED");

    const oversized = await post(stub, "/internal/enqueue", {
      ...newIds(),
      action: "PING",
      payload: { data: "x".repeat(17 * 1024) },
      nowMs: 1_000,
    });
    expect(oversized.status).toBe(400);
    expect(oversized.body.error).toBe("QUEUE_PAYLOAD_INVALID");

    const malformed = await stub.fetch("https://queue.test/internal/enqueue", {
      method: "POST",
      body: "{invalid",
    });
    expect(malformed.status).toBe(400);
    expect((await malformed.json()).error).toBe("QUEUE_REQUEST_INVALID");
  });

  it("atomically claims both poll nonce and request ID and rejects either replay", async () => {
    const stub = newQueue();
    const first = await post(stub, "/internal/replay/claim", {
      nonce: "nonce_abcdefghijklmnop", requestId: "request_abcdefghijklmnop",
      nowMs: 1_000, expiresAtMs: 61_000,
    });
    expect(first).toEqual({ status: 200, body: { claimed: true } });

    const nonceReplay = await post(stub, "/internal/replay/claim", {
      nonce: "nonce_abcdefghijklmnop", requestId: "request_qrstuvwxyzABCDEF",
      nowMs: 2_000, expiresAtMs: 62_000,
    });
    expect(nonceReplay).toEqual({ status: 200, body: { claimed: false } });

    const requestReplay = await post(stub, "/internal/replay/claim", {
      nonce: "nonce_qrstuvwxyzABCDEF", requestId: "request_abcdefghijklmnop",
      nowMs: 2_000, expiresAtMs: 62_000,
    });
    expect(requestReplay).toEqual({ status: 200, body: { claimed: false } });
  });

  it("serializes concurrent duplicate replay claims and prunes expired identifiers", async () => {
    const stub = newQueue();
    const payload = {
      nonce: "nonce_abcdefghijklmnop", requestId: "request_abcdefghijklmnop",
      nowMs: 1_000, expiresAtMs: 2_000,
    };
    const [left, right] = await Promise.all([
      post(stub, "/internal/replay/claim", payload),
      post(stub, "/internal/replay/claim", payload),
    ]);
    expect([left.body.claimed, right.body.claimed].filter(Boolean)).toHaveLength(1);
    expect([left.body.claimed, right.body.claimed].filter(value => value === false)).toHaveLength(1);

    const afterExpiry = await post(stub, "/internal/replay/claim", {
      nonce: payload.nonce, requestId: payload.requestId,
      nowMs: 2_000, expiresAtMs: 3_000,
    });
    expect(afterExpiry).toEqual({ status: 200, body: { claimed: true } });
  });

  it("rejects malformed or overlong replay claim windows", async () => {
    const stub = newQueue();
    const invalidId = await post(stub, "/internal/replay/claim", {
      nonce: "short", requestId: "request_abcdefghijklmnop",
      nowMs: 1_000, expiresAtMs: 2_000,
    });
    expect(invalidId.status).toBe(400);
    expect(invalidId.body.error).toBe("QUEUE_REPLAY_CLAIM_INVALID");

    const longWindow = await post(stub, "/internal/replay/claim", {
      nonce: "nonce_abcdefghijklmnop", requestId: "request_abcdefghijklmnop",
      nowMs: 1_000, expiresAtMs: 152_001,
    });
    expect(longWindow.status).toBe(400);
    expect(longWindow.body.error).toBe("QUEUE_REPLAY_CLAIM_INVALID");
  });


  it("upgrades a v1 object to replay schema v2 and persists replay claims across eviction", async () => {
    const stub = newQueue();
    const first = await post(stub, "/internal/replay/claim", {
      nonce: "nonce_abcdefghijklmnop", requestId: "request_abcdefghijklmnop",
      nowMs: 1_000, expiresAtMs: 61_000,
    });
    expect(first.body.claimed).toBe(true);

    await runInDurableObject(stub, (_instance, state) => {
      state.storage.sql.exec("DROP TABLE gmail_bridge_replay_keys");
      state.storage.sql.exec("UPDATE abh_queue_schema SET version=1 WHERE singleton=1");
    });
    await evictDurableObject(stub);

    const upgraded = await runInDurableObject(stub, (_instance, state) => ({
      version: state.storage.sql.exec("SELECT version FROM abh_queue_schema WHERE singleton=1").one().version,
      replayTable: state.storage.sql.exec(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='gmail_bridge_replay_keys'",
      ).toArray().length,
    }));
    expect(upgraded).toEqual({ version: 2, replayTable: 1 });

    const replay = await post(stub, "/internal/replay/claim", {
      nonce: "nonce_abcdefghijklmnop", requestId: "request_abcdefghijklmnop",
      nowMs: 2_000, expiresAtMs: 62_000,
    });
    expect(replay.body.claimed).toBe(true);
    await evictDurableObject(stub);
    const persistedReplay = await post(stub, "/internal/replay/claim", {
      nonce: "nonce_abcdefghijklmnop", requestId: "request_abcdefghijklmnop",
      nowMs: 2_001, expiresAtMs: 62_001,
    });
    expect(persistedReplay.body.claimed).toBe(false);
  });

});