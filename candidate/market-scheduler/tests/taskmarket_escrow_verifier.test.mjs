import test from "node:test";
import assert from "node:assert/strict";
import {
  BASE_USDC,
  TEMPO_OUSD,
  TEMPO_TASKMARKET_DIAMOND,
  TEMPO_TASKMARKET_FORWARDER,
  BOUNTY_MODE_TOPIC,
  ERC20_TRANSFER_TOPIC,
  TASKMARKET_DIAMOND,
  TASKMARKET_FORWARDER,
  TASK_CREATED_TOPIC,
  verifyAndPersistTaskmarketEscrows,
  verifyTaskmarketEscrowReceipt,
} from "../src/taskmarket_escrow_verifier.mjs";

const word = value => BigInt(value).toString(16).padStart(64, "0");
const taskId = "0x" + "11".repeat(32);
const txHash = "0x" + "22".repeat(32);
const reward = 5_000_000n;
const expirySeconds = 1_893_456_000n;
const recipientTopic = "0x" + TASKMARKET_DIAMOND.slice(2).padStart(64, "0");

function listing(overrides = {}) {
  return {
    source: "taskmarket",
    sourceId: taskId,
    escrowTxHash: txHash,
    rewardBaseUnits: reward.toString(),
    chainId: 8453,
    rewardCurrency: "USDC",
    mode: "bounty",
    stakeRequired: false,
    deadline: new Date(Number(expirySeconds) * 1000).toISOString(),
    url: "https://taskmarket.dev/tasks/" + taskId,
    ...overrides,
  };
}

function receipt(overrides = {}) {
  return {
    transactionHash: txHash,
    status: "0x1",
    to: TASKMARKET_FORWARDER,
    blockNumber: "0x64",
    logs: [
      {
        address: TASKMARKET_DIAMOND,
        topics: [
          TASK_CREATED_TOPIC,
          taskId,
          "0x" + "33".repeat(32),
          BOUNTY_MODE_TOPIC,
        ],
        data: "0x" + word(reward) + word(expirySeconds) + word(0) + word(0),
      },
      {
        address: BASE_USDC,
        topics: [
          ERC20_TRANSFER_TOPIC,
          "0x" + "44".repeat(32),
          recipientTopic,
        ],
        data: "0x" + word(reward),
      },
    ],
    ...overrides,
  };
}

test("verifies the canonical TaskCreated bounty event and matching USDC escrow transfer", () => {
  const result = verifyTaskmarketEscrowReceipt(receipt(), "0x80", listing());
  assert.equal(result.status, "VERIFIED");
  assert.equal(result.evidence.reward_base_units, reward.toString());
  assert.equal(result.evidence.usdc_transferred_base_units, reward.toString());
  assert.equal(result.evidence.confirmations, "28");
});

test("does not pass funding when the matching USDC transfer is absent", () => {
  const candidate = receipt({ logs: receipt().logs.slice(0, 1) });
  const result = verifyTaskmarketEscrowReceipt(candidate, "0x80", listing());
  assert.equal(result.status, "FAILED");
  assert.equal(result.reason, "matching_usdc_escrow_transfer_missing");
});

test("rejects a TaskCreated event for a different task id", () => {
  const changed = receipt();
  changed.logs[0].topics[1] = "0x" + "55".repeat(32);
  const result = verifyTaskmarketEscrowReceipt(changed, "0x80", listing());
  assert.equal(result.status, "FAILED");
  assert.equal(result.reason, "task_created_bounty_event_missing");
});

test("defers escrow proof until the receipt has twelve confirmations", () => {
  const result = verifyTaskmarketEscrowReceipt(receipt(), "0x6f", listing());
  assert.equal(result.status, "DEFERRED");
  assert.equal(result.reason, "confirmations_pending");
});

test("rejects reward mismatches and worker-stake requirements", () => {
  const rewardMismatch = verifyTaskmarketEscrowReceipt(receipt(), "0x80", listing({
    rewardBaseUnits: "6000000",
  }));
  assert.equal(rewardMismatch.reason, "escrow_reward_mismatch");

  const stakeRequired = verifyTaskmarketEscrowReceipt(receipt(), "0x80", listing({
    stakeRequired: true,
  }));
  assert.equal(stakeRequired.reason, "task_terms_not_eligible");
});

test("persists only the funding gate after independent chain proof", async () => {
  const gates = [
    { name: "listing_state", passed: true, blocked: false },
    { name: "funding", passed: false, blocked: true, reason: "escrow_signal_requires_independent_verification" },
    { name: "payout_route", passed: false, blocked: true, reason: "secondary_verification_not_yet_performed" },
  ];
  let updateArgs = null;
  const database = {
    prepare(sql) {
      return {
        bind(...args) {
          this.args = args;
          this.sql = sql;
          return this;
        },
        async first() {
          return { assessment_id: 7, gates_json: JSON.stringify(gates) };
        },
        async run() {
          updateArgs = this.args;
          return { meta: { changes: 1 } };
        },
      };
    },
  };
  let rpcCalls = 0;
  const fetchImpl = async (_url, request) => {
    rpcCalls += 1;
    const method = JSON.parse(request.body).method;
    const result = method === "eth_chainId" ? "0x2105" : method === "eth_blockNumber" ? "0x80" : receipt();
    return { ok: true, text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result }) };
  };
  const result = await verifyAndPersistTaskmarketEscrows({
    database,
    listings: [listing()],
    rpcUrl: "https://base-rpc.example",
    fetchImpl,
    now: new Date("2026-12-04T22:00:00.000Z"),
  });
  assert.equal(result.verified, 1);
  assert.ok(updateArgs);
  const updated = JSON.parse(updateArgs[0]);
  assert.equal(updated.find(gate => gate.name === "funding").passed, true);
  assert.equal(updated.find(gate => gate.name === "funding").blocked, false);
  assert.equal(updated.find(gate => gate.name === "payout_route").passed, false);
});

test("falls back to another public Base RPC when the configured endpoint is unavailable", async () => {
  const gates = [
    { name: "funding", passed: false, blocked: true },
    { name: "payout_route", passed: false, blocked: true },
  ];
  let updateArgs = null;
  const database = {
    prepare() {
      return {
        bind(...args) { this.args = args; return this; },
        async first() { return { assessment_id: 9, gates_json: JSON.stringify(gates) }; },
        async run() { updateArgs = this.args; return { meta: { changes: 1 } }; },
      };
    },
  };
  const seen = [];
  const fetchImpl = async (url, request) => {
    seen.push(new URL(url).origin);
    if (new URL(url).hostname === "configured-base-rpc.example") throw new TypeError("redirect rejected");
    const method = JSON.parse(request.body).method;
    const result = method === "eth_chainId" ? "0x2105" : method === "eth_blockNumber" ? "0x80" : receipt();
    return { ok: true, text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result }) };
  };
  const result = await verifyAndPersistTaskmarketEscrows({
    database,
    listings: [listing()],
    rpcUrl: "https://configured-base-rpc.example",
    fetchImpl,
    now: new Date("2026-12-08T19:00:00.000Z"),
  });
  assert.equal(result.verified, 1);
  assert.ok(seen.some(url => new URL(url).origin === "https://base-rpc.publicnode.com"));
  assert.ok(updateArgs);
  const updated = JSON.parse(updateArgs[0]);
  assert.equal(updated.find(gate => gate.name === "funding").passed, true);
});


test("rotates the bounded escrow verification window so deferred tasks cannot starve later listings", async () => {
  const listings = Array.from({ length: 25 }, (_, index) => listing({
    sourceId: "0x" + (index + 1).toString(16).padStart(2, "0").repeat(32),
    escrowTxHash: "0x" + (index + 101).toString(16).padStart(2, "0").repeat(32),
  }));
  const selectedByRun = [];
  let activeReceipts = 0;
  let maxConcurrentReceipts = 0;
  const database = {
    prepare() {
      return {
        bind() { return this; },
        async first() { return { assessment_id: 1, gates_json: JSON.stringify([
          { name: "funding", passed: false, blocked: true },
        ]) }; },
      };
    },
  };
  const fetchImpl = async (_url, request) => {
    const body = JSON.parse(request.body);
    if (body.method === "eth_getTransactionReceipt") {
      selectedByRun.push(body.params[0]);
      activeReceipts += 1;
      maxConcurrentReceipts = Math.max(maxConcurrentReceipts, activeReceipts);
      await new Promise(resolve => setTimeout(resolve, 1));
      activeReceipts -= 1;
    }
    const result = body.method === "eth_chainId" ? "0x2105"
      : body.method === "eth_blockNumber" ? "0x100" : null;
    return { ok: true, text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result }) };
  };
  const firstTime = new Date("2026-12-04T00:00:00.000Z");
  const secondTime = new Date(firstTime.getTime() + 6 * 60 * 60 * 1000);
  const first = await verifyAndPersistTaskmarketEscrows({
    database, listings, rpcUrl: "https://base-rpc.example", fetchImpl, now: firstTime,
  });
  const firstBatch = new Set(selectedByRun);
  selectedByRun.length = 0;
  const second = await verifyAndPersistTaskmarketEscrows({
    database, listings, rpcUrl: "https://base-rpc.example", fetchImpl, now: secondTime,
  });
  const secondBatch = new Set(selectedByRun);
  assert.equal(first.examined, 20);
  assert.equal(second.examined, 20);
  assert.equal(first.deferred, 20);
  assert.equal(second.deferred, 20);
  assert.equal(firstBatch.size, 20);
  assert.equal(secondBatch.size, 20);
  assert.equal(new Set([...firstBatch, ...secondBatch]).size, 25);
  assert.ok(maxConcurrentReceipts <= 5);
  assert.ok(maxConcurrentReceipts > 1);
});

test("records a safe deferred reason when every Base RPC endpoint is unavailable", async () => {
  const database = {
    prepare() {
      return {
        bind() { return this; },
        async first() { return { gates_json: JSON.stringify([{ name: "funding", passed: false, blocked: true }]) }; },
      };
    },
  };
  const result = await verifyAndPersistTaskmarketEscrows({
    database,
    listings: [listing()],
    rpcUrl: "https://configured-base-rpc.example",
    fetchImpl: async () => { throw new TypeError("network failure"); },
  });
  assert.equal(result.deferred, 1);
  assert.equal(result.status, "PARTIAL");
  assert.equal(result.deferred_reasons.base_rpc_unavailable, 1);
});

test("uses public Base RPC fallbacks when no configured RPC URL is present", async () => {
  const gates = [{ name: "funding", passed: false, blocked: true }];
  let updateArgs = null;
  const seen = [];
  const database = {
    prepare() {
      return {
        bind(...args) { this.args = args; return this; },
        async first() { return { assessment_id: 8, gates_json: JSON.stringify(gates) }; },
        async run() { updateArgs = this.args; return { meta: { changes: 1 } }; },
      };
    },
  };
  const fetchImpl = async (url, request) => {
    seen.push(new URL(url).origin);
    const method = JSON.parse(request.body).method;
    const result = method === "eth_chainId" ? "0x2105" : method === "eth_blockNumber" ? "0x80" : receipt();
    return { ok: true, text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result }) };
  };
  const result = await verifyAndPersistTaskmarketEscrows({
    database,
    listings: [listing()],
    rpcUrl: "",
    fetchImpl,
    now: new Date("2026-12-08T19:00:00.000Z"),
  });
  assert.equal(result.verified, 1);
  assert.ok(seen.some(url => new URL(url).origin === "https://base-rpc.publicnode.com"));
  assert.ok(updateArgs);
});


test("follows a same-host HTTPS redirect from a public Base RPC endpoint", async () => {
  const gates = [{ name: "funding", passed: false, blocked: true }];
  let updateArgs = null;
  const seen = [];
  const database = {
    prepare() {
      return {
        bind(...args) { this.args = args; return this; },
        async first() { return { assessment_id: 15, gates_json: JSON.stringify(gates) }; },
        async run() { updateArgs = this.args; return { meta: { changes: 1 } }; },
      };
    },
  };
  const fetchImpl = async (url, request) => {
    seen.push(url);
    if (url === "https://rpcfree.com/base-rpc") {
      return { ok: false, status: 301, headers: { get: name => name === "location" ? "/base-rpc/" : null } };
    }
    const method = JSON.parse(request.body).method;
    const result = method === "eth_chainId" ? "0x2105" : method === "eth_blockNumber" ? "0x80" : receipt();
    return { ok: true, text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result }) };
  };
  const result = await verifyAndPersistTaskmarketEscrows({
    database, listings: [listing()], rpcUrl: "https://rpcfree.com/base-rpc", fetchImpl,
    now: new Date("2026-12-08T19:00:00.000Z"),
  });
  assert.equal(result.verified, 1);
  assert.ok(seen.includes("https://rpcfree.com/base-rpc/"));
  assert.ok(updateArgs);
});

test("rejects cross-host RPC redirects and continues to the next trusted Base endpoint", async () => {
  const gates = [{ name: "funding", passed: false, blocked: true }];
  let updateArgs = null;
  const seen = [];
  const database = {
    prepare() {
      return {
        bind(...args) { this.args = args; return this; },
        async first() { return { assessment_id: 16, gates_json: JSON.stringify(gates) }; },
        async run() { updateArgs = this.args; return { meta: { changes: 1 } }; },
      };
    },
  };
  const fetchImpl = async (url, request) => {
    seen.push(url);
    if (url === "https://rpcfree.com/base-rpc") {
      return { ok: false, status: 301, headers: { get: name => name === "location" ? "https://untrusted.example/rpc" : null } };
    }
    const method = JSON.parse(request.body).method;
    const result = method === "eth_chainId" ? "0x2105" : method === "eth_blockNumber" ? "0x80" : receipt();
    return { ok: true, text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result }) };
  };
  const result = await verifyAndPersistTaskmarketEscrows({
    database, listings: [listing()], rpcUrl: "https://rpcfree.com/base-rpc", fetchImpl,
    now: new Date("2026-12-08T19:00:00.000Z"),
  });
  assert.equal(result.verified, 1);
  assert.ok(!seen.some(url => url.includes("untrusted.example")));
  assert.ok(seen.some(url => new URL(url).origin === "https://base-rpc.publicnode.com"));
  assert.ok(updateArgs);
});

test("falls back when a configured Base RPC reports the wrong chain id", async () => {
  const gates = [{ name: "funding", passed: false, blocked: true }];
  let updateArgs = null;
  const seen = [];
  const database = {
    prepare() {
      return {
        bind(...args) { this.args = args; return this; },
        async first() { return { assessment_id: 17, gates_json: JSON.stringify(gates) }; },
        async run() { updateArgs = this.args; return { meta: { changes: 1 } }; },
      };
    },
  };
  const fetchImpl = async (url, request) => {
    const host = new URL(url).hostname;
    seen.push(host);
    const method = JSON.parse(request.body).method;
    const result = method === "eth_chainId"
      ? (host === "configured-base-rpc.example" ? "0x1" : "0x2105")
      : method === "eth_blockNumber" ? "0x80" : receipt();
    return { ok: true, text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result }) };
  };
  const result = await verifyAndPersistTaskmarketEscrows({
    database, listings: [listing()], rpcUrl: "https://configured-base-rpc.example", fetchImpl,
    now: new Date("2026-12-08T19:00:00.000Z"),
  });
  assert.equal(result.verified, 1);
  assert.ok(seen.includes("configured-base-rpc.example"));
  assert.ok(seen.includes("base-rpc.publicnode.com"));
  assert.ok(updateArgs);
});

test("skips unsupported Taskmarket testnets instead of checking them against mainnet", async () => {
  let databaseCalls = 0;
  const database = { prepare() { databaseCalls += 1; throw new Error("must_not_query"); } };
  const result = await verifyAndPersistTaskmarketEscrows({
    database,
    listings: [listing({ chainId: 42431 })],
    rpcUrl: "https://base-rpc.example",
  });
  assert.equal(result.skipped, 1);
  assert.equal(result.failed, 0);
  assert.equal(databaseCalls, 0);
});

test("skips Base escrow RPC for TaskMarket entries with a positive submission fee", async () => {
  let databaseCalls = 0;
  const database = { prepare() { databaseCalls += 1; throw new Error("must_not_query"); } };
  const result = await verifyAndPersistTaskmarketEscrows({
    database,
    listings: [listing({ entryFeeAmount: "0.001" })],
    rpcUrl: "https://base-rpc.example",
  });
  assert.equal(result.skipped, 1);
  assert.equal(result.examined, 0);
  assert.equal(databaseCalls, 0);
});

const tempoRecipientTopic = "0x" + TEMPO_TASKMARKET_DIAMOND.slice(2).padStart(64, "0");
function tempoListing(overrides = {}) {
  return listing({
    chainId: 4217,
    rewardCurrency: "OUSD",
    rewardBaseUnits: "240000",
    sourceId: "0x" + "66".repeat(32),
    escrowTxHash: "0x" + "77".repeat(32),
    url: "https://taskmarket.dev/tasks/" + "0x" + "66".repeat(32),
    ...overrides,
  });
}
function tempoReceipt(overrides = {}) {
  const item = tempoListing();
  return {
    transactionHash: item.escrowTxHash,
    status: "0x1",
    to: TEMPO_TASKMARKET_FORWARDER,
    blockNumber: "0x64",
    logs: [
      {
        address: TEMPO_TASKMARKET_DIAMOND,
        topics: [
          TASK_CREATED_TOPIC,
          item.sourceId,
          "0x" + "88".repeat(32),
          BOUNTY_MODE_TOPIC,
        ],
        data: "0x" + word(240000n) + word(expirySeconds) + word(0) + word(0),
      },
      {
        address: TEMPO_OUSD,
        topics: [
          ERC20_TRANSFER_TOPIC,
          "0x" + "99".repeat(32),
          tempoRecipientTopic,
        ],
        data: "0x" + word(240000n),
      },
    ],
    ...overrides,
  };
}

test("verifies Tempo TaskCreated and matching OUSD transfer without confusing it with Base USDC", () => {
  const result = verifyTaskmarketEscrowReceipt(tempoReceipt(), "0x80", tempoListing());
  assert.equal(result.status, "VERIFIED");
  assert.equal(result.evidence.chain_id, 4217);
  assert.equal(result.evidence.currency, "OUSD");
  assert.equal(result.evidence.token, TEMPO_OUSD);
  assert.equal(result.evidence.explorer_url, "https://explore.tempo.xyz/tx/" + tempoListing().escrowTxHash);
});

test("rejects a Tempo listing when its reward currency is mislabeled as USDC", () => {
  const result = verifyTaskmarketEscrowReceipt(tempoReceipt(), "0x80", tempoListing({ rewardCurrency: "USDC" }));
  assert.equal(result.status, "FAILED");
  assert.equal(result.reason, "taskmarket_proof_input_invalid");
});

test("does not pass Tempo funding when the matching OUSD transfer is absent", () => {
  const candidate = tempoReceipt({ logs: tempoReceipt().logs.slice(0, 1) });
  const result = verifyTaskmarketEscrowReceipt(candidate, "0x80", tempoListing());
  assert.equal(result.status, "FAILED");
  assert.equal(result.reason, "matching_ousd_escrow_transfer_missing");
});

test("refuses Tempo RPC endpoints that report the wrong chain id", async () => {
  const gates = [{ name: "funding", passed: false, blocked: true }];
  let writes = 0;
  const database = {
    prepare() {
      return {
        bind() { return this; },
        async first() { return { assessment_id: 13, gates_json: JSON.stringify(gates) }; },
        async run() { writes += 1; return { meta: { changes: 1 } }; },
      };
    },
  };
  const result = await verifyAndPersistTaskmarketEscrows({
    database,
    listings: [tempoListing()],
    fetchImpl: async (_url, request) => {
      const method = JSON.parse(request.body).method;
      const rpcResult = method === "eth_chainId" ? "0x2105" : "0x80";
      return { ok: true, text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result: rpcResult }) };
    },
  });
  assert.equal(result.failed, 1);
  assert.equal(result.failed_reasons.rpc_chain_id_mismatch, 1);
  assert.equal(writes, 0);
});

test("checks Tempo mainnet using official RPC aliases and falls back when the primary is unavailable", async () => {
  const gates = [
    { name: "funding", passed: false, blocked: true },
    { name: "payout_route", passed: false, blocked: true },
  ];
  let updateArgs = null;
  const database = {
    prepare() {
      return {
        bind(...args) { this.args = args; return this; },
        async first() { return { assessment_id: 12, gates_json: JSON.stringify(gates) }; },
        async run() { updateArgs = this.args; return { meta: { changes: 1 } }; },
      };
    },
  };
  const seen = [];
  const fetchImpl = async (url, request) => {
    seen.push(new URL(url).origin);
    if (new URL(url).hostname === "rpc.mainnet.tempo.xyz") {
      throw new TypeError("temporary official RPC outage");
    }
    const method = JSON.parse(request.body).method;
    const result = method === "eth_chainId" ? "0x1079" : method === "eth_blockNumber" ? "0x80" : tempoReceipt();
    return { ok: true, text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result }) };
  };
  const result = await verifyAndPersistTaskmarketEscrows({
    database,
    listings: [tempoListing()],
    fetchImpl,
    now: new Date("2026-12-08T19:00:00.000Z"),
  });
  assert.equal(result.verified, 1);
  assert.ok(seen.includes("https://rpc.mainnet.tempo.xyz"));
  assert.ok(seen.includes("https://rpc.tempo.xyz"));
  const updated = JSON.parse(updateArgs[0]);
  assert.equal(updated.find(gate => gate.name === "funding").passed, true);
  assert.ok(updated.find(gate => gate.name === "funding").evidence_urls.includes(
    "https://explore.tempo.xyz/tx/" + tempoListing().escrowTxHash
  ));
});
