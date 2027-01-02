import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const NOW = 1_800_000_000_000;
const protocolSource = readFileSync(fileURLToPath(new URL("../Protocol.gs", import.meta.url)), "utf8");
const executorSource = readFileSync(fileURLToPath(new URL("../Executor.gs", import.meta.url)), "utf8");

function signedBytes(bytes) {
  return [...bytes].map(byte => byte > 127 ? byte - 256 : byte);
}
function unsignedBytes(bytes) {
  return Buffer.from(bytes.map(byte => byte & 0xff));
}
function createHarness({ createFails = false, foundDraft = false, lockAvailable = true } = {}) {
  const properties = new Map();
  let createCalls = 0;
  let draftHeaders = foundDraft ? [{ name: "X-ABH-Command-ID", value: "command_123456789012" }] : [];
  const Utilities = {
    DigestAlgorithm: { SHA_256: "SHA_256" },
    Charset: { UTF_8: "UTF-8" },
    computeHmacSha256Signature(value, secret) {
      return signedBytes(createHmac("sha256", Buffer.from(secret, "utf8")).update(String(value), "utf8").digest());
    },
    computeDigest(algorithm, value) {
      if (algorithm !== "SHA_256") throw new Error("UNSUPPORTED_DIGEST");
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
  };
  const gmail = { Users: { Drafts: {
    create() {
      createCalls++;
      if (createFails) throw new Error("UPSTREAM_TIMEOUT");
      return { id: "draft_123", message: { id: "message_123" } };
    },
    list() { return { drafts: foundDraft ? [{ id: "draft_123" }] : [] }; },
    get() { return { message: { id: "message_123", payload: { headers: draftHeaders } } }; },
  } } };
  const context = vm.createContext({
    Utilities,
    Date: class extends Date { static now() { return NOW; } },
    LockService: { getScriptLock: () => ({ tryLock: () => lockAvailable, releaseLock() {} }) },
    PropertiesService: { getScriptProperties: () => ({
      getProperty: key => properties.has(key) ? properties.get(key) : null,
      setProperty: (key, value) => properties.set(key, value),
    }) },
  });
  vm.runInContext(protocolSource, context, { filename: "Protocol.gs" });
  vm.runInContext(executorSource, context, { filename: "Executor.gs" });
  const command = {
    commandId: "command_123456789012",
    leaseId: "lease_123456789012",
    action: "CREATE_DRAFT",
    payload: { to: "client@example.com", subject: "Approved draft", body: "Hello\nWorld" },
  };
  return {
    context, command, properties, gmail,
    calls: () => createCalls,
    setFoundDraft(value) {
      foundDraft = value;
      draftHeaders = value ? [{ name: "X-ABH-Command-ID", value: command.commandId }] : [];
    },
  };
}

test("CREATE_DRAFT persists completion and duplicate leases never create a second draft", () => {
  const h = createHarness();
  const first = h.context.abhExecuteCreateDraft_(h.command, { gmail: h.gmail });
  const second = h.context.abhExecuteCreateDraft_(h.command, { gmail: h.gmail });
  assert.equal(first.status, "completed");
  assert.equal(first.result.duplicate, false);
  assert.equal(second.status, "completed");
  assert.equal(second.result.duplicate, true);
  assert.equal(h.calls(), 1);
});

test("ambiguous Gmail create outcome is never blindly retried", () => {
  const h = createHarness({ createFails: true });
  const first = h.context.abhExecuteCreateDraft_(h.command, { gmail: h.gmail });
  const second = h.context.abhExecuteCreateDraft_(h.command, { gmail: h.gmail });
  assert.equal(first.status, "permanent_failure");
  assert.equal(first.result.code, "DRAFT_CREATE_OUTCOME_INDETERMINATE");
  assert.equal(second.status, "permanent_failure");
  assert.equal(second.result.code, "DRAFT_OUTCOME_INDETERMINATE");
  assert.equal(h.calls(), 1);
});

test("ambiguous create is reconciled by the deterministic MIME marker", () => {
  const h = createHarness({ createFails: true });
  h.context.abhExecuteCreateDraft_(h.command, { gmail: h.gmail });
  h.setFoundDraft(true);
  const reconciled = h.context.abhExecuteCreateDraft_(h.command, { gmail: h.gmail });
  assert.equal(reconciled.status, "completed");
  assert.equal(reconciled.result.duplicate, true);
  assert.equal(reconciled.result.draftId, "draft_123");
  assert.equal(h.calls(), 1);
});

test("reusing a command ID with changed content is rejected", () => {
  const h = createHarness();
  h.context.abhExecuteCreateDraft_(h.command, { gmail: h.gmail });
  const changed = { ...h.command, payload: { ...h.command.payload, body: "different" } };
  assert.throws(() => h.context.abhExecuteCreateDraft_(changed, { gmail: h.gmail }), /DRAFT_COMMAND_ID_CONFLICT/);
  assert.equal(h.calls(), 1);
});

test("ledger capacity stops before Gmail side effects", () => {
  const h = createHarness();
  h.properties.set("ABH_GMAIL_DRAFT_EXECUTION_V1", JSON.stringify(Object.fromEntries(
    Array.from({ length: 80 }, (_, i) => ["command_" + String(i).padStart(16, "0"), {
      state: "COMPLETED", fingerprint: "A".repeat(43), draftId: "d" + i, messageId: "m" + i, updatedAtMs: NOW
    }])
  )));
  assert.throws(() => h.context.abhExecuteCreateDraft_(h.command, { gmail: h.gmail }), /DRAFT_LEDGER_CAPACITY/);
  assert.equal(h.calls(), 0);
});


test("lock contention stops before Gmail side effects", () => {
  const h = createHarness({ lockAvailable: false });
  assert.throws(() => h.context.abhExecuteCreateDraft_(h.command, { gmail: h.gmail }), /DRAFT_EXECUTION_LOCK_UNAVAILABLE/);
  assert.equal(h.calls(), 0);
});
