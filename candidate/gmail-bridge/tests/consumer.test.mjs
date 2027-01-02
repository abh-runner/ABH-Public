import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import {
  signLeasedCommand,
  signBatchResponse,
} from "../src/queue-contract.mjs";

const SECRET = "synthetic-bridge-secret-for-consumer-tests-32-bytes";
const ORIGIN = "https://bridge.example.test";
const START = 1_800_000_000_000;
const protocol = readFileSync(fileURLToPath(new URL("../Protocol.gs", import.meta.url)), "utf8");
const executor = readFileSync(fileURLToPath(new URL("../Executor.gs", import.meta.url)), "utf8");
const consumer = readFileSync(fileURLToPath(new URL("../Consumer.gs", import.meta.url)), "utf8");

function signedBytes(bytes) { return [...bytes].map(byte => byte > 127 ? byte - 256 : byte); }
function unsignedBytes(bytes) { return Buffer.from(bytes.map(byte => byte & 0xff)); }
function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") return "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonical(value[key])).join(",") + "}";
  return JSON.stringify(value);
}
function validSignature(domain, envelope) {
  const { signature, ...unsigned } = envelope;
  const expected = createHmac("sha256", SECRET).update(domain + canonical(unsigned), "utf8").digest("base64url");
  assert.equal(signature, expected);
}

function createHarness({ action = "CREATE_DRAFT", lockAvailable = true, createAfterPersistThrows = false } = {}) {
  const properties = new Map();
  const drafts = new Map();
  let createCalls = 0;
  let uuidCounter = 0;
  const Utilities = {
    DigestAlgorithm: { SHA_256: "SHA_256" },
    Charset: { UTF_8: "UTF-8" },
    computeHmacSha256Signature(value, secret) {
      return signedBytes(createHmac("sha256", Buffer.from(secret, "utf8")).update(String(value), "utf8").digest());
    },
    computeDigest(algorithm, value) {
      assert.equal(algorithm, "SHA_256");
      return signedBytes(createHash("sha256").update(String(value), "utf8").digest());
    },
    base64Encode(bytes) { return unsignedBytes(bytes).toString("base64"); },
    base64EncodeWebSafe(bytes) {
      return unsignedBytes(bytes).toString("base64").replaceAll("+", "-").replaceAll("/", "_");
    },
    newBlob(value) {
      const bytes = Buffer.from(String(value), "utf8");
      return { getBytes: () => signedBytes(bytes) };
    },
    getUuid() {
      uuidCounter++;
      return "00000000-0000-4000-8000-" + String(uuidCounter).padStart(12, "0");
    },
  };
  const gmail = { Users: { Drafts: {
    create(request) {
      createCalls++;
      const raw = Buffer.from(request.message.raw.replaceAll("-", "+").replaceAll("_", "/"), "base64").toString("utf8");
      const marker = raw.match(/X-ABH-Command-ID: ([A-Za-z0-9_-]+)/)?.[1];
      const id = "draft_" + createCalls;
      const messageId = "message_" + createCalls;
      drafts.set(id, { messageId, marker });
      if (createAfterPersistThrows) throw new Error("SYNTHETIC_TIMEOUT_AFTER_PERSIST");
      return { id, message: { id: messageId } };
    },
    list() { return { drafts: [...drafts.keys()].map(id => ({ id })) }; },
    get(_user, id) {
      const draft = drafts.get(id);
      return { message: { id: draft.messageId, payload: { headers: [
        { name: "X-ABH-Command-ID", value: draft.marker }
      ] } } };
    },
  } } };
  const context = vm.createContext({
    Utilities,
    URL,
    Date: class extends Date { static now() { return clock; } },
    LockService: { getScriptLock: () => ({ tryLock: () => lockAvailable, releaseLock() {} }) },
    PropertiesService: { getScriptProperties: () => ({
      getProperty: key => properties.has(key) ? properties.get(key) : null,
      setProperty: (key, value) => properties.set(key, value),
    }) },
  });
  vm.runInContext(protocol, context, { filename: "Protocol.gs" });
  vm.runInContext(executor, context, { filename: "Executor.gs" });
  vm.runInContext(consumer, context, { filename: "Consumer.gs" });

  let clock = START;
  const command = {
    commandId: "command_consumer_0001",
    action,
    payload: action === "CREATE_DRAFT"
      ? { to: "buyer@example.com", subject: "Approved draft", body: "Draft only." }
      : {},
  };
  let state = "PENDING";
  let attempt = 0;
  let leaseId = null;
  let leaseExpiresAtMs = null;
  const ackRecords = new Map();
  let loseAckBeforePersist = false;
  let loseAckAfterPersist = false;
  const replay = new Set();

  function postJson(url, payload) {
    const path = new URL(url).pathname;
    if (path === "/internal/bridge/poll") {
      validSignature("ABH-GMAIL-POLL-V1\n", payload);
      const verified = payload;
      if (verified.expiresAtMs <= clock || replay.has(payload.nonce) || replay.has(payload.requestId)) {
        throw new Error("SYNTHETIC_POLL_REPLAY_OR_EXPIRY");
      }
      replay.add(payload.nonce); replay.add(payload.requestId);
      if (state === "LEASED" && leaseExpiresAtMs <= clock) state = "PENDING";
      const commands = [];
      if (state === "PENDING") {
        attempt++;
        leaseId = "lease_consumer_" + String(attempt).padStart(4, "0");
        leaseExpiresAtMs = clock + 60_000;
        state = "LEASED";
        commands.push(signLeasedCommand({
          commandId: command.commandId,
          clientId: "project-gmail-bridge",
          action: command.action,
          payload: command.payload,
          leaseId,
          leaseExpiresAtMs,
          attempt,
          issuedAtMs: clock,
        }, SECRET));
      }
      return signBatchResponse({
        requestId: verified.requestId,
        clientId: "project-gmail-bridge",
        issuedAtMs: clock,
        commands,
      }, SECRET);
    }
    if (path === "/internal/bridge/ack") {
      if (loseAckBeforePersist) throw new Error("SYNTHETIC_ACK_NETWORK_LOSS_BEFORE_PERSIST");
      validSignature("ABH-GMAIL-ACK-V1\n", payload);
      const prior = ackRecords.get(payload.ackId);
      let kind;
      if (prior) {
        if (prior !== payload.signature) throw new Error("SYNTHETIC_ACK_CONFLICT");
        kind = "duplicate";
      } else {
        if (state !== "LEASED" || payload.commandId !== command.commandId ||
            payload.leaseId !== leaseId || leaseExpiresAtMs <= clock) {
          throw Object.assign(new Error("QUEUE_ACK_STALE_LEASE"), { code: "QUEUE_ACK_STALE_LEASE" });
        }
        ackRecords.set(payload.ackId, payload.signature);
        if (payload.status === "completed" || payload.status === "permanent_failure") state = "TERMINAL";
        else state = "PENDING";
        kind = "accepted";
      }
      if (loseAckAfterPersist) throw new Error("SYNTHETIC_ACK_RESPONSE_LOST_AFTER_PERSIST");
      return { kind, commandId: payload.commandId };
    }
    throw new Error("UNEXPECTED_PATH");
  }

  return {
    context, command, properties, gmail, postJson,
    now: () => clock,
    setNow(value) { clock = value; },
    setLoseAckBeforePersist(value) { loseAckBeforePersist = value; },
    setLoseAckAfterPersist(value) { loseAckAfterPersist = value; },
    createCalls: () => createCalls,
    state: () => state,
    attempts: () => attempt,
    drafts,
  };
}

function cycle(h) {
  return h.context.abhRunBridgePollCycle_({
    origin: ORIGIN,
    secret: SECRET,
    postJson: h.postJson,
    now: h.now,
    executionDependencies: { gmail: h.gmail, properties: h.context.PropertiesService.getScriptProperties(),
      lock: h.context.LockService.getScriptLock(), utilities: h.context.Utilities, now: h.now },
  });
}

test("full poll → signed batch verification → CREATE_DRAFT → signed ACK completes once", async () => {
  const h = createHarness();
  const result = await cycle(h);
  assert.deepEqual(JSON.parse(JSON.stringify(result)), {
    polled: 1, acknowledged: 1, completed: 1, retryable: 0, permanent: 0
  });
  assert.equal(h.state(), "TERMINAL");
  assert.equal(h.createCalls(), 1);
});

test("ACK lost before persistence: expired lease is reclaimed and completed ledger prevents a second draft", async () => {
  const h = createHarness();
  h.setLoseAckBeforePersist(true);
  assert.throws(() => cycle(h), /SYNTHETIC_ACK_NETWORK_LOSS_BEFORE_PERSIST/);
  assert.equal(h.createCalls(), 1);
  assert.equal(h.state(), "LEASED");
  h.setLoseAckBeforePersist(false);
  h.setNow(START + 60_000);
  const recovered = await cycle(h);
  assert.equal(recovered.completed, 1);
  assert.equal(recovered.acknowledged, 1);
  assert.equal(h.attempts(), 2);
  assert.equal(h.createCalls(), 1);
  assert.equal(h.state(), "TERMINAL");
});

test("ACK response lost after durable persistence does not re-run the command", async () => {
  const h = createHarness();
  h.setLoseAckAfterPersist(true);
  assert.throws(() => cycle(h), /SYNTHETIC_ACK_RESPONSE_LOST_AFTER_PERSIST/);
  assert.equal(h.state(), "TERMINAL");
  assert.equal(h.createCalls(), 1);
  h.setLoseAckAfterPersist(false);
  const empty = await cycle(h);
  assert.equal(empty.polled, 0);
  assert.equal(h.createCalls(), 1);
});

test("batch signature failure prevents every command side effect", async () => {
  const h = createHarness();
  const broken = (url, payload) => {
    const result = h.postJson(url, payload);
    if (new URL(url).pathname.endsWith("/poll")) return { ...result, commands: [] };
    return result;
  };
  assert.throws(() => h.context.abhRunBridgePollCycle_({
    origin: ORIGIN, secret: SECRET, postJson: broken, now: h.now,
    executionDependencies: { gmail: h.gmail, properties: h.context.PropertiesService.getScriptProperties(),
      lock: h.context.LockService.getScriptLock(), utilities: h.context.Utilities, now: h.now },
  }), /QUEUE_SIGNATURE_INVALID/);
  assert.equal(h.createCalls(), 0);
});

test("lock contention maps to a retryable signed ACK without Gmail side effects", async () => {
  const h = createHarness({ lockAvailable: false });
  const result = await cycle(h);
  assert.equal(result.retryable, 1);
  assert.equal(result.acknowledged, 1);
  assert.equal(h.createCalls(), 0);
  assert.equal(h.state(), "PENDING");
});

test("unsupported but authenticated queue actions are terminal and never call Gmail", async () => {
  const h = createHarness({ action: "PING" });
  const result = await cycle(h);
  assert.equal(result.permanent, 1);
  assert.equal(result.acknowledged, 1);
  assert.equal(h.createCalls(), 0);
});

test("origin pin rejects HTTP, paths, credentials and cross-origin transport", () => {
  const h = createHarness();
  assert.throws(() => h.context.abhRunBridgePollCycle_({
    origin: "http://bridge.example.test", secret: SECRET, postJson: h.postJson, now: h.now
  }), /BRIDGE_ORIGIN_INVALID/);
  assert.throws(() => h.context.abhBridgePostJson_("https://evil.example/internal/bridge/poll", {}, ORIGIN), /BRIDGE_URL_NOT_ALLOWED/);
});


test("Gmail create persists then times out: next lease reconciles marker without a second create", async () => {
  const h = createHarness({ createAfterPersistThrows: true });
  const first = await cycle(h);
  assert.equal(first.retryable, 1);
  assert.equal(h.createCalls(), 1);
  assert.equal(h.state(), "PENDING");
  const second = await cycle(h);
  assert.equal(second.completed, 1);
  assert.equal(second.acknowledged, 1);
  assert.equal(h.attempts(), 2);
  assert.equal(h.createCalls(), 1);
  assert.equal(h.state(), "TERMINAL");
});
