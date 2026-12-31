import { describe, expect, it } from "vitest";
import { env } from "cloudflare:workers";

const RESERVE_SQL = `
  INSERT INTO abh_customer_communication_outbox (
    idempotency_key, recipient_key_hash, message_sha256, policy_version,
    action, utc_day, decision, reason, state, last_transition_reason,
    created_at, updated_at
  )
  SELECT ?, ?, ?, ?, ?, ?, 'ALLOW', ?, 'RESERVED', ?, ?, ?
  WHERE
    (SELECT COUNT(*) FROM abh_customer_communication_outbox
     WHERE utc_day = ? AND state IN ('RESERVED','SENDING','SENT','FAILED','UNCERTAIN'))
    < ?
    AND
    (SELECT COUNT(*) FROM abh_customer_communication_outbox
     WHERE utc_day = ? AND recipient_key_hash = ?
       AND state IN ('RESERVED','SENDING','SENT','FAILED','UNCERTAIN'))
    < ?
  ON CONFLICT(idempotency_key) DO NOTHING
`;

const POLICY_VERSION = "customer-communication-policy.v1";
const STAMP = "2026-12-31T12:00:00.000Z";
let sequence = 0;

function nextId(prefix) {
  sequence += 1;
  return `${prefix}-${String(sequence).padStart(4, "0")}`;
}

function hashFor(n) {
  return n.toString(16).padStart(64, "0");
}

async function count(sql, ...values) {
  const row = await env.DB.prepare(sql).bind(...values).first();
  return Number(row?.total ?? 0);
}

async function reserve({
  key = nextId("opaque"),
  recipient = hashFor(1),
  message = hashFor(sequence + 100),
  day = "2026-12-01",
  globalLimit = 100,
  recipientLimit = 100,
} = {}) {
  return env.DB.prepare(RESERVE_SQL).bind(
    key, recipient, message, POLICY_VERSION,
    "approved_proposal", day, "within_approved_policy", "reserved", STAMP, STAMP,
    day, globalLimit, day, recipient, recipientLimit,
  ).run();
}

async function insertDecision({ key, decision, state, reason, day, recipient }) {
  return env.DB.prepare(`
    INSERT INTO abh_customer_communication_outbox (
      idempotency_key, recipient_key_hash, message_sha256, policy_version,
      action, utc_day, decision, reason, state, last_transition_reason,
      created_at, updated_at
    ) VALUES (?, ?, ?, ?, 'invalid', ?, ?, ?, ?, ?, ?, ?)
  `).bind(
    key, recipient, hashFor(sequence + 500), POLICY_VERSION,
    day, decision, reason, state, reason, STAMP, STAMP,
  ).run();
}

describe("customer communication ledger — local D1 binding semantics", () => {
  it("applies migration 0039 and creates both durable tables", async () => {
    const outbox = await count(
      "SELECT COUNT(*) AS total FROM sqlite_master WHERE type='table' AND name='abh_customer_communication_outbox'",
    );
    const events = await count(
      "SELECT COUNT(*) AS total FROM sqlite_master WHERE type='table' AND name='abh_customer_communication_events'",
    );
    expect(outbox).toBe(1);
    expect(events).toBe(1);
  });

  it("reserves quota atomically under concurrent same-recipient writers", async () => {
    const day = "2026-12-02";
    const recipient = hashFor(22);
    const attempts = await Promise.all(
      Array.from({ length: 8 }, () => reserve({
        recipient, day, globalLimit: 100, recipientLimit: 2,
      })),
    );
    expect(attempts.filter((r) => r.meta.changes > 0)).toHaveLength(2);
    expect(await count(
      "SELECT COUNT(*) AS total FROM abh_customer_communication_outbox WHERE utc_day=? AND recipient_key_hash=? AND state='RESERVED'",
      day, recipient,
    )).toBe(2);
    expect(await count(
      "SELECT COUNT(*) AS total FROM abh_customer_communication_events WHERE event_type='RESERVED' AND idempotency_key IN (SELECT idempotency_key FROM abh_customer_communication_outbox WHERE utc_day=? AND recipient_key_hash=?)",
      day, recipient,
    )).toBe(2);
  });

  it("enforces the global quota atomically across different recipients", async () => {
    const day = "2026-12-03";
    const attempts = await Promise.all(
      Array.from({ length: 8 }, (_, i) => reserve({
        recipient: hashFor(30 + i), day, globalLimit: 3, recipientLimit: 100,
      })),
    );
    expect(attempts.filter((r) => r.meta.changes === 1)).toHaveLength(3);
    expect(await count(
      "SELECT COUNT(*) AS total FROM abh_customer_communication_outbox WHERE utc_day=? AND state='RESERVED'",
      day,
    )).toBe(3);
  });

  it("does not count DENIED or ESCALATED decisions against quota", async () => {
    const day = "2026-12-04";
    const recipient = hashFor(44);
    await insertDecision({
      key: nextId("denied"), decision: "DENY", state: "DENIED",
      reason: "policy_denied", day, recipient,
    });
    await insertDecision({
      key: nextId("escalated"), decision: "ESCALATE", state: "ESCALATED",
      reason: "owner_review_required", day, recipient,
    });
    const first = await reserve({ recipient, day, globalLimit: 2, recipientLimit: 2 });
    const second = await reserve({ recipient, day, globalLimit: 2, recipientLimit: 2 });
    const third = await reserve({ recipient, day, globalLimit: 2, recipientLimit: 2 });
    expect(first.meta.changes).toBeGreaterThan(1);
    expect(second.meta.changes).toBeGreaterThan(1);
    expect(third.meta.changes).toBe(0);
  });

  it("is idempotent for the same key and creates only one reservation event", async () => {
    const key = nextId("replay");
    const facts = { key, recipient: hashFor(55), message: hashFor(56), day: "2026-12-05" };
    const first = await reserve(facts);
    const second = await reserve(facts);
    expect(first.meta.changes).toBeGreaterThan(1);
    expect(second.meta.changes).toBe(0);
    expect(await count(
      "SELECT COUNT(*) AS total FROM abh_customer_communication_outbox WHERE idempotency_key=?",
      key,
    )).toBe(1);
    expect(await count(
      "SELECT COUNT(*) AS total FROM abh_customer_communication_events WHERE idempotency_key=?",
      key,
    )).toBe(1);
  });

  it("appends state-transition events and rejects illegal transitions", async () => {
    const key = nextId("transition");
    await reserve({ key, day: "2026-12-06" });
    const sending = await env.DB.prepare(`
      UPDATE abh_customer_communication_outbox
      SET state='SENDING', last_transition_reason='provider_send_started', updated_at=?
      WHERE idempotency_key=? AND state='RESERVED'
    `).bind("2026-12-31T12:01:00.000Z", key).run();
    expect(sending.meta.changes).toBeGreaterThan(1);
    const sent = await env.DB.prepare(`
      UPDATE abh_customer_communication_outbox
      SET state='SENT', last_transition_reason='provider_delivered', updated_at=?
      WHERE idempotency_key=? AND state='SENDING'
    `).bind("2026-12-31T12:02:00.000Z", key).run();
    expect(sent.meta.changes).toBeGreaterThan(1);
    expect(await count(
      "SELECT COUNT(*) AS total FROM abh_customer_communication_events WHERE idempotency_key=?",
      key,
    )).toBe(3);
    await expect(env.DB.prepare(`
      UPDATE abh_customer_communication_outbox
      SET state='SENDING', last_transition_reason='invalid_transition', updated_at=?
      WHERE idempotency_key=? AND state='SENT'
    `).bind("2026-12-31T12:03:00.000Z", key).run()).rejects.toThrow();
  });

  it("RETURNING counts only recovered outbox rows when audit triggers also write", async () => {
    const day = "2026-12-12";
    const first = nextId("recover");
    const second = nextId("recover");
    await reserve({ key: first, day, recipient: hashFor(120) });
    await reserve({ key: second, day, recipient: hashFor(121) });
    await env.DB.prepare(`
      UPDATE abh_customer_communication_outbox
      SET state='SENDING', last_transition_reason='provider_send_started', updated_at=?
      WHERE idempotency_key=? AND state='RESERVED'
    `).bind("2026-12-31T12:01:00.000Z", first).run();

    const recovered = await env.DB.prepare(`
      UPDATE abh_customer_communication_outbox
      SET state='UNCERTAIN', last_transition_reason='recovery_after_unresolved_send', updated_at=?
      WHERE state='SENDING' AND updated_at <= ?
      RETURNING idempotency_key
    `).bind("2026-12-31T12:02:00.000Z", "2026-12-31T12:01:00.000Z").all();

    expect(recovered.results.map((row) => row.idempotency_key)).toEqual([first]);
    expect(recovered.meta.changes).toBeGreaterThan(1);
    expect(await count(
      "SELECT COUNT(*) AS total FROM abh_customer_communication_events WHERE idempotency_key=?",
      first,
    )).toBe(3);
    expect(await count(
      "SELECT COUNT(*) AS total FROM abh_customer_communication_outbox WHERE idempotency_key=? AND state='RESERVED'",
      second,
    )).toBe(1);
  });

  it("prevents identity rewrites, outbox deletion, and audit-event mutation", async () => {
    const key = nextId("immutable");
    await reserve({ key, day: "2026-12-07" });
    await expect(env.DB.prepare(
      "UPDATE abh_customer_communication_outbox SET message_sha256=? WHERE idempotency_key=?",
    ).bind(hashFor(88), key).run()).rejects.toThrow();
    await expect(env.DB.prepare(
      "DELETE FROM abh_customer_communication_outbox WHERE idempotency_key=?",
    ).bind(key).run()).rejects.toThrow();
    await expect(env.DB.prepare(
      "UPDATE abh_customer_communication_events SET reason='changed' WHERE idempotency_key=?",
    ).bind(key).run()).rejects.toThrow();
    await expect(env.DB.prepare(
      "DELETE FROM abh_customer_communication_events WHERE idempotency_key=?",
    ).bind(key).run()).rejects.toThrow();
  });

  it("rolls back the reservation if its audit trigger fails", async () => {
    const key = nextId("rollback");
    await env.DB.prepare(`
      CREATE TRIGGER test_fail_communication_event
      BEFORE INSERT ON abh_customer_communication_events
      BEGIN
        SELECT RAISE(ABORT, 'forced audit failure');
      END
    `).run();
    try {
      await expect(reserve({ key, day: "2026-12-08" })).rejects.toThrow();
      expect(await count(
        "SELECT COUNT(*) AS total FROM abh_customer_communication_outbox WHERE idempotency_key=?",
        key,
      )).toBe(0);
    } finally {
      await env.DB.prepare("DROP TRIGGER IF EXISTS test_fail_communication_event").run();
    }
  });

  it("rejects PII-bearing identifiers, free-text reasons, and unknown actions at SQL level", async () => {
    await expect(env.DB.prepare(`
      INSERT INTO abh_customer_communication_outbox (
        idempotency_key, recipient_key_hash, message_sha256, policy_version,
        action, utc_day, decision, reason, state, last_transition_reason,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'DENY', ?, 'DENIED', ?, ?, ?)
    `).bind(
      "client@example.com", hashFor(90), hashFor(91), POLICY_VERSION,
      "invalid", "2026-12-09", "policy_denied", "policy_denied", STAMP, STAMP,
    ).run()).rejects.toThrow();

    await expect(env.DB.prepare(`
      INSERT INTO abh_customer_communication_outbox (
        idempotency_key, recipient_key_hash, message_sha256, policy_version,
        action, utc_day, decision, reason, state, last_transition_reason,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'DENY', ?, 'DENIED', ?, ?, ?)
    `).bind(
      nextId("bad-action"), hashFor(92), hashFor(93), POLICY_VERSION,
      "send_anything", "2026-12-10", "policy_denied", "policy_denied", STAMP, STAMP,
    ).run()).rejects.toThrow();

    await expect(env.DB.prepare(`
      INSERT INTO abh_customer_communication_outbox (
        idempotency_key, recipient_key_hash, message_sha256, policy_version,
        action, utc_day, decision, reason, state, last_transition_reason,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'DENY', ?, 'DENIED', ?, ?, ?)
    `).bind(
      nextId("bad-reason"), hashFor(94), hashFor(95), POLICY_VERSION,
      "invalid", "2026-12-11", "raw client@example.com", "policy_denied", STAMP, STAMP,
    ).run()).rejects.toThrow();
  });
});
