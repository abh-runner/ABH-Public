const ACTIONS = new Set(["PING", "READ_METADATA", "CREATE_DRAFT"]);
const ACK_STATUSES = new Set(["completed", "retryable_failure", "permanent_failure"]);
const MAX_ATTEMPTS = 5;
const MAX_BATCH = 5;
const MAX_LEASE_MS = 5 * 60 * 1000;
const MAX_BACKOFF_MS = 15 * 60 * 1000;
const SCHEMA_VERSION = 2;
const MAX_PAYLOAD_BYTES = 16 * 1024;
const MAX_RESULT_BYTES = 4 * 1024;
const MAX_BRIDGE_REPLAY_TTL_MS = 150_000;

function fail(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function validId(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{16,128}$/.test(value);
}

function boundedJson(value, maxBytes, code) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw fail(code);
  let json;
  try { json = JSON.stringify(value); } catch { throw fail(code); }
  if (new TextEncoder().encode(json).byteLength > maxBytes) throw fail(code);
  return json;
}

function rows(cursor) {
  return cursor.toArray();
}

/**
 * Dedicated SQLite-backed queue storage primitive.
 *
 * This class is intentionally NOT exported through the Gmail Worker and has
 * no public route or binding. A future private Worker service must authenticate
 * and verify signed poll/ACK envelopes before calling these state transitions.
 * Never perform Gmail/network work inside this Durable Object.
 */
export class GmailCommandQueueDurableObject {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.ready = ctx.blockConcurrencyWhile(() => {
      const sql = ctx.storage.sql;
      sql.exec(`
        CREATE TABLE IF NOT EXISTS abh_queue_schema (
          singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
          version INTEGER NOT NULL
        );
        INSERT OR IGNORE INTO abh_queue_schema(singleton, version) VALUES (1, 1);
        CREATE TABLE IF NOT EXISTS gmail_commands (
          command_id TEXT PRIMARY KEY,
          idempotency_key TEXT NOT NULL UNIQUE,
          request_fingerprint TEXT NOT NULL,
          action TEXT NOT NULL CHECK (action IN ('PING','READ_METADATA','CREATE_DRAFT')),
          payload_json TEXT NOT NULL,
          status TEXT NOT NULL CHECK (status IN ('PENDING','LEASED','COMPLETED','DEAD')),
          attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt BETWEEN 0 AND 5),
          available_at_ms INTEGER NOT NULL,
          lease_id TEXT UNIQUE,
          lease_expires_at_ms INTEGER,
          terminal_status TEXT,
          result_json TEXT,
          created_at_ms INTEGER NOT NULL,
          updated_at_ms INTEGER NOT NULL,
          CHECK ((status = 'LEASED' AND lease_id IS NOT NULL AND lease_expires_at_ms IS NOT NULL)
            OR (status <> 'LEASED' AND lease_id IS NULL AND lease_expires_at_ms IS NULL)),
          CHECK ((status IN ('COMPLETED','DEAD') AND terminal_status IS NOT NULL)
            OR (status IN ('PENDING','LEASED') AND terminal_status IS NULL))
        );
        CREATE TABLE IF NOT EXISTS gmail_acknowledgements (
          ack_id TEXT PRIMARY KEY,
          command_id TEXT NOT NULL REFERENCES gmail_commands(command_id),
          lease_id TEXT NOT NULL,
          status TEXT NOT NULL CHECK (status IN ('completed','retryable_failure','permanent_failure')),
          fingerprint TEXT NOT NULL,
          received_at_ms INTEGER NOT NULL,
          UNIQUE(command_id, lease_id)
        );
        CREATE INDEX IF NOT EXISTS gmail_commands_ready
          ON gmail_commands(status, available_at_ms, created_at_ms);
        CREATE INDEX IF NOT EXISTS gmail_commands_expired
          ON gmail_commands(status, lease_expires_at_ms);
        CREATE TABLE IF NOT EXISTS gmail_bridge_replay_keys (
          key_type TEXT NOT NULL CHECK (key_type IN ('nonce','request')),
          key_value TEXT NOT NULL,
          expires_at_ms INTEGER NOT NULL,
          PRIMARY KEY (key_type, key_value)
        );
        CREATE INDEX IF NOT EXISTS gmail_bridge_replay_expiry
          ON gmail_bridge_replay_keys(expires_at_ms);
      `);
      const version = rows(sql.exec("SELECT version FROM abh_queue_schema WHERE singleton = 1"))[0]?.version;
      if (version === 1) {
        // Additive v1 -> v2 upgrade: the replay-key table above is created
        // idempotently before advancing the persisted schema marker.
        sql.exec("UPDATE abh_queue_schema SET version = ? WHERE singleton = 1", SCHEMA_VERSION);
      } else if (version !== SCHEMA_VERSION) {
        throw fail("QUEUE_SCHEMA_VERSION_UNSUPPORTED");
      }
    });
  }

  async fetch(request) {
    await this.ready;
    if (request.method !== "POST") return Response.json({ error: "METHOD_NOT_ALLOWED" }, { status: 405 });
    const url = new URL(request.url);
    try {
      const raw = await request.text();
      if (new TextEncoder().encode(raw).byteLength > 24 * 1024) throw fail("QUEUE_REQUEST_TOO_LARGE");
      let body;
      try { body = JSON.parse(raw); } catch { throw fail("QUEUE_REQUEST_INVALID"); }
      let result;
      if (url.pathname === "/internal/enqueue") result = this.enqueue(body);
      else if (url.pathname === "/internal/claim") result = this.claim(body);
      else if (url.pathname === "/internal/ack") result = this.acknowledge(body);
      else if (url.pathname === "/internal/replay/claim") result = { claimed: this.claimReplay(body) };
      else throw fail("QUEUE_NOT_FOUND");
      return Response.json(result, { status: 200, headers: { "cache-control": "no-store" } });
    } catch (error) {
      const code = typeof error?.code === "string" ? error.code : "QUEUE_INTERNAL_ERROR";
      const status = code === "QUEUE_NOT_FOUND" ? 404
        : code === "QUEUE_METHOD_NOT_ALLOWED" ? 405
        : code === "QUEUE_IDEMPOTENCY_CONFLICT" || code === "QUEUE_ACK_CONFLICT" ? 409
        : 400;
      return Response.json({ error: code }, { status, headers: { "cache-control": "no-store" } });
    }
  }

  enqueue({ commandId, idempotencyKey, fingerprint, action, payload, nowMs = Date.now() }) {
    if (![commandId, idempotencyKey, fingerprint].every(validId) || !Number.isSafeInteger(nowMs)) {
      throw fail("QUEUE_ENQUEUE_INVALID");
    }
    if (!ACTIONS.has(action)) throw fail("QUEUE_ACTION_NOT_ALLOWED");
    const payloadJson = boundedJson(payload, MAX_PAYLOAD_BYTES, "QUEUE_PAYLOAD_INVALID");
    return this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const existing = rows(sql.exec(
        "SELECT command_id, request_fingerprint FROM gmail_commands WHERE idempotency_key = ?", idempotencyKey
      ))[0];
      if (existing) {
        if (existing.request_fingerprint !== fingerprint) throw fail("QUEUE_IDEMPOTENCY_CONFLICT");
        return { kind: "duplicate", commandId: existing.command_id };
      }
      sql.exec(`INSERT INTO gmail_commands
        (command_id,idempotency_key,request_fingerprint,action,payload_json,status,available_at_ms,created_at_ms,updated_at_ms)
        VALUES (?,?,?,?,?,'PENDING',?,?,?)`,
        commandId, idempotencyKey, fingerprint, action, payloadJson, nowMs, nowMs, nowMs);
      return { kind: "accepted", commandId };
    });
  }

  claim({ nowMs = Date.now(), leaseMs = 60_000, batchSize = MAX_BATCH } = {}) {
    if (!Number.isSafeInteger(nowMs) || !Number.isInteger(leaseMs) || leaseMs < 1 ||
        leaseMs > MAX_LEASE_MS || !Number.isInteger(batchSize) || batchSize < 1 || batchSize > MAX_BATCH) {
      throw fail("QUEUE_CLAIM_ARGUMENT_INVALID");
    }
    return this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      sql.exec(`UPDATE gmail_commands
        SET status = CASE WHEN attempt >= ? THEN 'DEAD' ELSE 'PENDING' END,
            terminal_status = CASE WHEN attempt >= ? THEN 'attempts_exhausted' ELSE NULL END,
            lease_id = NULL, lease_expires_at_ms = NULL, available_at_ms = ?, updated_at_ms = ?
        WHERE status = 'LEASED' AND lease_expires_at_ms <= ?`,
        MAX_ATTEMPTS, MAX_ATTEMPTS, nowMs, nowMs, nowMs);
      const ready = rows(sql.exec(`SELECT command_id, action, payload_json, attempt
        FROM gmail_commands WHERE status = 'PENDING' AND available_at_ms <= ?
        ORDER BY created_at_ms, command_id LIMIT ?`, nowMs, batchSize));
      return ready.map(row => {
        const attempt = row.attempt + 1;
        const leaseId = crypto.randomUUID().replaceAll("-", "_");
        const expires = nowMs + leaseMs;
        sql.exec(`UPDATE gmail_commands SET status='LEASED', attempt=?, lease_id=?,
          lease_expires_at_ms=?, updated_at_ms=? WHERE command_id=? AND status='PENDING'`,
          attempt, leaseId, expires, nowMs, row.command_id);
        return { commandId: row.command_id, action: row.action, payload: JSON.parse(row.payload_json),
          attempt, leaseId, leaseExpiresAtMs: expires };
      });
    });
  }

  claimReplay({ nonce, requestId, expiresAtMs, nowMs = Date.now() }) {
    if (!validId(nonce) || !validId(requestId) || !Number.isSafeInteger(nowMs) ||
        !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= nowMs ||
        expiresAtMs - nowMs > MAX_BRIDGE_REPLAY_TTL_MS) {
      throw fail("QUEUE_REPLAY_CLAIM_INVALID");
    }
    return this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      sql.exec("DELETE FROM gmail_bridge_replay_keys WHERE expires_at_ms <= ?", nowMs);
      const prior = rows(sql.exec(
        "SELECT key_type FROM gmail_bridge_replay_keys WHERE (key_type='nonce' AND key_value=?) OR (key_type='request' AND key_value=?) LIMIT 1",
        nonce, requestId,
      ))[0];
      if (prior) return false;
      sql.exec("INSERT INTO gmail_bridge_replay_keys(key_type,key_value,expires_at_ms) VALUES ('nonce',?,?)", nonce, expiresAtMs);
      sql.exec("INSERT INTO gmail_bridge_replay_keys(key_type,key_value,expires_at_ms) VALUES ('request',?,?)", requestId, expiresAtMs);
      return true;
    });
  }

  acknowledge({ ackId, commandId, leaseId, status, fingerprint, result = {}, nowMs = Date.now() }) {
    if (![ackId, commandId, leaseId, fingerprint].every(validId) || !ACK_STATUSES.has(status) ||
        !Number.isSafeInteger(nowMs)) throw fail("QUEUE_ACK_INVALID");
    const resultJson = boundedJson(result, MAX_RESULT_BYTES, "QUEUE_ACK_RESULT_INVALID");
    return this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const prior = rows(sql.exec(
        "SELECT fingerprint, command_id FROM gmail_acknowledgements WHERE ack_id = ?", ackId
      ))[0];
      if (prior) {
        if (prior.fingerprint !== fingerprint || prior.command_id !== commandId) throw fail("QUEUE_ACK_CONFLICT");
        return { kind: "duplicate", commandId };
      }
      const command = rows(sql.exec(
        "SELECT status, lease_id, lease_expires_at_ms, attempt FROM gmail_commands WHERE command_id = ?", commandId
      ))[0];
      if (!command || command.status !== "LEASED" || command.lease_id !== leaseId ||
          !Number.isSafeInteger(command.lease_expires_at_ms) || command.lease_expires_at_ms <= nowMs) {
        throw fail("QUEUE_ACK_STALE_LEASE");
      }
      try {
        sql.exec(`INSERT INTO gmail_acknowledgements
          (ack_id,command_id,lease_id,status,fingerprint,received_at_ms) VALUES (?,?,?,?,?,?)`,
          ackId, commandId, leaseId, status, fingerprint, nowMs);
      } catch { throw fail("QUEUE_ACK_CONFLICT"); }
      if (status === "completed") {
        sql.exec(`UPDATE gmail_commands SET status='COMPLETED',terminal_status='completed',result_json=?,
          lease_id=NULL,lease_expires_at_ms=NULL,updated_at_ms=? WHERE command_id=?`, resultJson, nowMs, commandId);
      } else if (status === "permanent_failure" || command.attempt >= MAX_ATTEMPTS) {
        sql.exec(`UPDATE gmail_commands SET status='DEAD',terminal_status=?,result_json=?,
          lease_id=NULL,lease_expires_at_ms=NULL,updated_at_ms=? WHERE command_id=?`,
          status === "permanent_failure" ? "permanent_failure" : "attempts_exhausted", resultJson, nowMs, commandId);
      } else {
        const delay = Math.min(30_000 * (2 ** (command.attempt - 1)), MAX_BACKOFF_MS);
        sql.exec(`UPDATE gmail_commands SET status='PENDING',available_at_ms=?,result_json=?,
          lease_id=NULL,lease_expires_at_ms=NULL,updated_at_ms=? WHERE command_id=?`,
          nowMs + delay, resultJson, nowMs, commandId);
      }
      return { kind: "accepted", commandId };
    });
  }
}
