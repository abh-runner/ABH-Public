import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const NOW = 1_800_000_000_000;
const SECRET = "golden-vector-secret-at-least-32-bytes-long";
const sourcePath = fileURLToPath(new URL("../Protocol.gs", import.meta.url));
const source = readFileSync(sourcePath, "utf8");

function signedBytes(bytes) {
  return [...bytes].map(byte => byte > 127 ? byte - 256 : byte);
}

function unsignedBytes(bytes) {
  return Buffer.from(bytes.map(byte => byte & 0xff));
}

function createAppsScriptHarness() {
  const properties = new Map();
  let lockAvailable = true;
  class FixedDate extends Date {
    static now() { return NOW; }
  }
  const Utilities = {
    DigestAlgorithm: { SHA_256: "SHA_256" },
    Charset: { UTF_8: "UTF-8" },
    computeHmacSha256Signature(value, secret) {
      return signedBytes(createHmac("sha256", Buffer.from(secret, "utf8"))
        .update(String(value), "utf8").digest());
    },
    computeDigest(algorithm, value) {
      if (algorithm !== "SHA_256") throw new Error("UNSUPPORTED_DIGEST");
      return signedBytes(createHash("sha256").update(String(value), "utf8").digest());
    },
    base64EncodeWebSafe(bytes) {
      return unsignedBytes(bytes).toString("base64").replaceAll("+", "-").replaceAll("/", "_");
    },
    newBlob(value) {
      const bytes = Buffer.from(String(value), "utf8");
      return { getBytes: () => signedBytes(bytes) };
    },
  };
  const context = vm.createContext({
    Utilities,
    Date: FixedDate,
    LockService: {
      getScriptLock() {
        return {
          tryLock() { return lockAvailable; },
          releaseLock() {},
        };
      },
    },
    PropertiesService: {
      getScriptProperties() {
        return {
          getProperty(key) { return properties.has(key) ? properties.get(key) : null; },
          setProperty(key, value) { properties.set(key, value); },
        };
      },
    },
  });
  vm.runInContext(source, context, { filename: "Protocol.gs" });
  return {
    context,
    properties,
    setLockAvailable(value) { lockAvailable = value; },
  };
}

test("Apps Script V8 source matches Node/Apps Script command, poll, batch, and ACK golden vectors", () => {
  const { context } = createAppsScriptHarness();
  assert.equal(context.abhProtocolGoldenVectorTest_(), true);
  assert.equal(context.abhPollGoldenVectorTest_(), true);
  assert.equal(context.abhQueueBatchGoldenVectorTest_(), "OK");
  assert.equal(context.abhAcknowledgementGoldenVectorTest_(), "OK");
});

test("Apps Script replay-ledger validation prunes only well-formed expired records", () => {
  const { context } = createAppsScriptHarness();
  assert.equal(context.abhReplayLedgerValidationTest_(), "OK");
});

test("Apps Script replay claim is atomic-by-lock, idempotently rejects replay, and fails closed", () => {
  const harness = createAppsScriptHarness();
  const { context, properties, setLockAvailable } = harness;
  assert.equal(context.abhClaimReplay_("nonce_123456789012", "request_123456789012", NOW + 60_000), true);
  assert.throws(
    () => context.abhClaimReplay_("nonce_123456789012", "request_123456789012", NOW + 60_000),
    /BRIDGE_REPLAY_DETECTED/,
  );

  properties.set("ABH_GMAIL_BRIDGE_REPLAY_V1", "{broken");
  assert.throws(
    () => context.abhClaimReplay_("nonce_abcdefghijkl", "request_abcdefghijkl", NOW + 60_000),
    /BRIDGE_REPLAY_STORE_CORRUPT/,
  );

  properties.delete("ABH_GMAIL_BRIDGE_REPLAY_V1");
  setLockAvailable(false);
  assert.throws(
    () => context.abhClaimReplay_("nonce_abcdefghijkl", "request_abcdefghijkl", NOW + 60_000),
    /BRIDGE_REPLAY_LOCK_UNAVAILABLE/,
  );
});
