/**
 * Read-only TaskMarket Base escrow proof.
 *
 * A public API escrowTxHash is only a hint. Funding passes only when the
 * transaction receipt contains the canonical TaskCreated event for this task
 * and a matching USDC Transfer into the official TaskMarket Diamond.
 */
export const TASKMARKET_DIAMOND = "0xddc6cc3e4d11c1f3527b867c7dad4ed9869c33f7";
export const TASKMARKET_FORWARDER = "0x3a4e3cb30d95b3d21db1083136b94a3109e324c6";
export const BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
export const TEMPO_TASKMARKET_DIAMOND = "0xf4f4a00011b080ebc1e599a765d8bce7557b97e7";
export const TEMPO_TASKMARKET_FORWARDER = "0x0f40337879fee4074e4f4b77e0de8623b85ca8f7";
export const TEMPO_OUSD = "0x20c0000000000000000000006a37da5c996874be";
export const TASKMARKET_NETWORKS = Object.freeze({
  8453: {
    chainId: 8453, name: "base", currency: "USDC",
    diamond: TASKMARKET_DIAMOND, forwarder: TASKMARKET_FORWARDER, token: BASE_USDC,
    rpcErrorPrefix: "base_rpc", explorerTxBase: "https://basescan.org/tx/",
  },
  4217: {
    chainId: 4217, name: "tempo", currency: "OUSD",
    diamond: TEMPO_TASKMARKET_DIAMOND, forwarder: TEMPO_TASKMARKET_FORWARDER, token: TEMPO_OUSD,
    rpcErrorPrefix: "tempo_rpc", explorerTxBase: "https://explore.tempo.xyz/tx/",
  },
});
export const TASK_CREATED_TOPIC =
  "0xe0dc4072f8420c56e984e9c6eec7bad2e5616825f0d1ca581bd96ff3e8eec948";
export const ERC20_TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
export const BOUNTY_MODE_TOPIC = "0xa81913a5" + "0".repeat(56);
export const MIN_CONFIRMATIONS = 12;
export const MAX_TASKMARKET_ESCROW_CHECKS_PER_SCAN = 20;
const MAX_TASKMARKET_ESCROW_RPC_CONCURRENCY = 5;
const TASKMARKET_ESCROW_SCAN_INTERVAL_MS = 6 * 60 * 60 * 1000;
const MAX_RPC_RESPONSE_BYTES = 512 * 1024;
const RPC_TIMEOUT_MS = 12_000;

export const BASE_RPC_ENDPOINTS = [
  "https://base-rpc.publicnode.com",
  "https://public-base-mainnet.rpcnode.dev",
  "https://mainnet.base.org",
  "https://rpcfree.com/base-rpc",
];
export const TEMPO_RPC_ENDPOINTS = ["https://rpc.mainnet.tempo.xyz", "https://rpc.tempo.xyz"];

function networkForListing(listing) {
  return TASKMARKET_NETWORKS[Number(listing?.chainId)] ?? null;
}

function isHex(value, bytes) {
  return typeof value === "string" && new RegExp("^0x[0-9a-fA-F]{" + (bytes * 2) + "}$").test(value);
}

function parseUint(value) {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]+$/.test(value)) return null;
  try { return BigInt(value); } catch { return null; }
}

function dataWord(data, index) {
  if (typeof data !== "string" || !/^0x[0-9a-fA-F]*$/.test(data)) return null;
  const body = data.slice(2);
  const start = index * 64;
  if (body.length < start + 64) return null;
  return BigInt("0x" + body.slice(start, start + 64));
}

function safeReason(value) {
  return /^[a-z0-9_]{1,64}$/.test(value) ? value : "verification_failed";
}

export function verifyTaskmarketEscrowReceipt(receipt, latestBlock, listing) {
  const network = networkForListing(listing);
  if (!network) return { status: "FAILED", reason: "taskmarket_chain_unsupported" };
  const txHash = String(listing?.escrowTxHash ?? "").toLowerCase();
  const taskId = String(listing?.sourceId ?? "").toLowerCase();
  const rewardText = listing?.rewardBaseUnits;
  if (!isHex(txHash, 32) || !isHex(taskId, 32)
      || typeof rewardText !== "string" || !/^[0-9]{1,78}$/.test(rewardText)
      || BigInt(rewardText) <= 0n
      || listing.rewardCurrency !== network.currency) {
    return { status: "FAILED", reason: "taskmarket_proof_input_invalid" };
  }
  if (!receipt || typeof receipt !== "object") {
    return { status: "DEFERRED", reason: "transaction_receipt_not_found" };
  }
  if (String(receipt.transactionHash ?? "").toLowerCase() !== txHash) {
    return { status: "FAILED", reason: "transaction_hash_mismatch" };
  }
  if (String(receipt.status ?? "").toLowerCase() !== "0x1") {
    return { status: "FAILED", reason: "transaction_not_successful" };
  }
  const to = String(receipt.to ?? "").toLowerCase();
  if (to !== network.diamond && to !== network.forwarder) {
    return { status: "FAILED", reason: "transaction_target_mismatch" };
  }
  const blockNumber = parseUint(receipt.blockNumber);
  const head = typeof latestBlock === "bigint" ? latestBlock : parseUint(latestBlock);
  if (blockNumber === null || head === null || head < blockNumber) {
    return { status: "DEFERRED", reason: "confirmation_height_unavailable" };
  }
  const confirmations = head - blockNumber;
  if (confirmations < BigInt(MIN_CONFIRMATIONS)) {
    return { status: "DEFERRED", reason: "confirmations_pending" };
  }
  if (!Array.isArray(receipt.logs)) {
    return { status: "FAILED", reason: "receipt_logs_missing" };
  }

  const created = receipt.logs.find(log => {
    const topics = Array.isArray(log?.topics) ? log.topics : [];
    return String(log?.address ?? "").toLowerCase() === network.diamond
      && String(topics[0] ?? "").toLowerCase() === TASK_CREATED_TOPIC
      && String(topics[1] ?? "").toLowerCase() === taskId
      && String(topics[3] ?? "").toLowerCase() === BOUNTY_MODE_TOPIC;
  });
  if (!created) {
    return { status: "FAILED", reason: "task_created_bounty_event_missing" };
  }

  const reward = dataWord(created.data, 0);
  const expiry = dataWord(created.data, 1);
  const stakeRequired = dataWord(created.data, 2);
  if (reward === null || expiry === null || stakeRequired === null) {
    return { status: "FAILED", reason: "task_created_event_data_invalid" };
  }
  if (reward !== BigInt(rewardText)) {
    return { status: "FAILED", reason: "escrow_reward_mismatch" };
  }
  const expectedExpiry = Date.parse(String(listing.deadline ?? ""));
  if (!Number.isFinite(expectedExpiry)
      || expiry !== BigInt(Math.floor(expectedExpiry / 1000))) {
    return { status: "FAILED", reason: "escrow_expiry_mismatch" };
  }
  if (stakeRequired !== 0n || listing.stakeRequired !== false
      || String(listing.mode ?? "").toLowerCase() !== "bounty") {
    return { status: "FAILED", reason: "task_terms_not_eligible" };
  }

  const recipientTopic = "0x" + network.diamond.slice(2).padStart(64, "0");
  let tokenTransferred = 0n;
  for (const log of receipt.logs) {
    const topics = Array.isArray(log?.topics) ? log.topics : [];
    if (String(log?.address ?? "").toLowerCase() !== network.token
        || String(topics[0] ?? "").toLowerCase() !== ERC20_TRANSFER_TOPIC
        || String(topics[2] ?? "").toLowerCase() !== recipientTopic) continue;
    const amount = dataWord(log.data, 0);
    if (amount !== null) tokenTransferred += amount;
  }
  if (tokenTransferred < reward) {
    return { status: "FAILED", reason: `matching_${network.currency.toLowerCase()}_escrow_transfer_missing` };
  }

  return {
    status: "VERIFIED",
    reason: `task_created_event_and_${network.currency.toLowerCase()}_escrow_transfer_verified`,
    evidence: {
      transaction_hash: txHash,
      block_number: blockNumber.toString(),
      confirmations: confirmations.toString(),
      task_id: taskId,
      chain_id: network.chainId,
      currency: network.currency,
      reward_base_units: reward.toString(),
      token_transferred_base_units: tokenTransferred.toString(),
      [network.currency.toLowerCase() + "_transferred_base_units"]: tokenTransferred.toString(),
      contract: network.diamond,
      token: network.token,
      explorer_url: network.explorerTxBase + txHash,
    },
  };
}

async function fetchWithSafeRedirects(url, request, fetchImpl, network) {
  const original = new URL(url);
  let currentUrl = original.toString();
  for (let redirects = 0; redirects <= 2; redirects += 1) {
    const response = await fetchImpl(currentUrl, { ...request, redirect: "manual" });
    if (![301, 302, 303, 307, 308].includes(Number(response?.status))) return response;
    const location = response?.headers?.get?.("location");
    if (!location) throw new Error(network.rpcErrorPrefix + "_redirect_location_missing");
    let next;
    try { next = new URL(location, currentUrl); } catch {
      throw new Error(network.rpcErrorPrefix + "_redirect_url_invalid");
    }
    if (next.protocol !== "https:" || next.hostname !== original.hostname
        || next.username || next.password || next.hash || next.port) {
      throw new Error(network.rpcErrorPrefix + "_redirect_rejected");
    }
    if (redirects === 2) throw new Error(network.rpcErrorPrefix + "_redirect_limit");
    currentUrl = next.toString();
  }
  throw new Error(network.rpcErrorPrefix + "_redirect_limit");
}

async function rpcCall(rpcUrl, method, params, fetchImpl, network) {
  const prefix = network.rpcErrorPrefix;
  let endpoint;
  try { endpoint = new URL(rpcUrl); } catch {
    throw new Error(prefix + "_url_invalid");
  }
  if (endpoint.protocol !== "https:" || endpoint.username || endpoint.password
      || endpoint.hash || endpoint.port) {
    throw new Error(prefix + "_url_rejected");
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), RPC_TIMEOUT_MS);
  try {
    const response = await fetchWithSafeRedirects(endpoint.toString(), {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: controller.signal,
    }, fetchImpl, network);
    if (!response?.ok) throw new Error(prefix + "_http_error");
    const raw = await response.text();
    if (new TextEncoder().encode(raw).byteLength > MAX_RPC_RESPONSE_BYTES) {
      throw new Error(prefix + "_response_too_large");
    }
    let payload;
    try { payload = JSON.parse(raw); } catch {
      throw new Error(prefix + "_invalid_json");
    }
    if (!payload || payload.error || !Object.prototype.hasOwnProperty.call(payload, "result")) {
      throw new Error(prefix + "_result_unavailable");
    }
    return payload.result;
  } finally {
    clearTimeout(timeout);
  }
}

function rpcEndpoints(rpcUrl, network) {
  const configured = typeof rpcUrl === "string" ? rpcUrl.trim() : "";
  const fallbacks = network.chainId === 8453 ? BASE_RPC_ENDPOINTS : TEMPO_RPC_ENDPOINTS;
  return [...new Set([...(configured ? [configured] : []), ...fallbacks])];
}

async function rpcCallWithFallback(urls, method, params, fetchImpl, network, expectedChainId = null) {
  let lastError;
  for (const url of urls) {
    try {
      const result = await rpcCall(url, method, params, fetchImpl, network);
      if (expectedChainId !== null && parseUint(result) !== BigInt(expectedChainId)) {
        lastError = new Error(network.rpcErrorPrefix + "_chain_id_mismatch");
        continue;
      }
      return { result, endpoint: url };
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError ?? new Error(network.rpcErrorPrefix + "_unavailable");
}

function deferredRpcReason(error, network) {
  const message = String(error?.message ?? "");
  return safeReason(message.startsWith(network.rpcErrorPrefix + "_")
    ? message : network.rpcErrorPrefix + "_unavailable");
}

export async function verifyTaskmarketEscrow(listing, {
  rpcUrl,
  fetchImpl = fetch,
  latestBlock = null,
} = {}) {
  const network = networkForListing(listing);
  if (!network || !listing || listing.source !== "taskmarket") {
    return { status: "FAILED", reason: "taskmarket_chain_unsupported" };
  }
  const txHash = String(listing.escrowTxHash ?? "").toLowerCase();
  if (!isHex(txHash, 32)) return { status: "FAILED", reason: "escrow_transaction_hash_missing" };
  try {
    const endpoints = rpcEndpoints(rpcUrl, network);
    let trustedEndpoints = endpoints;
    if (latestBlock === null) {
      const chain = await rpcCallWithFallback(
        endpoints, "eth_chainId", [], fetchImpl, network, network.chainId,
      );
      trustedEndpoints = [chain.endpoint, ...endpoints.filter(url => url !== chain.endpoint)];
    }
    const receiptResult = await rpcCallWithFallback(trustedEndpoints, "eth_getTransactionReceipt", [txHash], fetchImpl, network);
    if (!receiptResult.result) return { status: "DEFERRED", reason: "transaction_receipt_not_found" };
    const head = latestBlock ?? (await rpcCallWithFallback(
      [receiptResult.endpoint, ...endpoints.filter(url => url !== receiptResult.endpoint)],
      "eth_blockNumber",
      [],
      fetchImpl,
      network,
    )).result;
    return verifyTaskmarketEscrowReceipt(receiptResult.result, head, listing);
  } catch (error) {
    const reason = deferredRpcReason(error, network);
    if (reason.endsWith("_chain_id_mismatch")) return { status: "FAILED", reason: "rpc_chain_id_mismatch" };
    return { status: "DEFERRED", reason };
  }
}

async function persistFundingProof(database, listing, proof, assessedAt) {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const row = await database.prepare(
      "SELECT assessment_id, gates_json FROM opportunity_assessments WHERE source='taskmarket' AND source_id=? ORDER BY assessed_at DESC LIMIT 1"
    ).bind(listing.sourceId).first();
    if (!row || typeof row.gates_json !== "string") return false;
    let gates;
    try { gates = JSON.parse(row.gates_json); } catch { return false; }
    if (!Array.isArray(gates)) return false;
    const funding = gates.find(gate => gate && gate.name === "funding");
    if (!funding || funding.passed === true) return false;
    const updated = gates.map(gate => gate?.name === "funding" ? {
      ...gate,
      passed: true,
      blocked: false,
      reason: proof.reason,
      evidence_urls: [
        listing.url,
        proof.evidence.explorer_url,
      ],
      assessed_at: assessedAt,
      proof: proof.evidence,
    } : gate);
    const write = await database.prepare(
      "UPDATE opportunity_assessments SET gates_json=?, assessed_at=? WHERE assessment_id=? AND gates_json=?"
    ).bind(JSON.stringify(updated), assessedAt, row.assessment_id, row.gates_json).run();
    if (Number(write?.meta?.changes ?? 0) === 1) return true;
  }
  return false;
}

export async function verifyAndPersistTaskmarketEscrows({
  database,
  listings,
  rpcUrl,
  fetchImpl = fetch,
  now = new Date(),
} = {}) {
  if (!database || !Array.isArray(listings)) {
    throw new TypeError("taskmarket_escrow_batch_input_invalid");
  }
  const summary = { status: "SUCCEEDED", examined: 0, verified: 0, deferred: 0, failed: 0, skipped: 0, deferred_reasons: {}, failed_reasons: {} };
  const candidates = [];
  for (const listing of listings) {
    if (listing?.source !== "taskmarket") continue;
    const network = networkForListing(listing);
    if (!network) {
      summary.skipped += 1;
      continue;
    }
    if (listing.entryFeeAmount !== null && Number.isFinite(Number(listing.entryFeeAmount))
        && Number(listing.entryFeeAmount) > 0) {
      summary.skipped += 1;
      continue;
    }
    const existing = await database.prepare(
      "SELECT gates_json FROM opportunity_assessments WHERE source='taskmarket' AND source_id=? ORDER BY assessed_at DESC LIMIT 1"
    ).bind(listing.sourceId).first();
    if (!existing || typeof existing.gates_json !== "string") {
      summary.skipped += 1;
      continue;
    }
    let gates;
    try { gates = JSON.parse(existing.gates_json); } catch {
      summary.failed += 1;
      continue;
    }
    if (!Array.isArray(gates)) {
      summary.failed += 1;
      continue;
    }
    const funding = gates.find(gate => gate && gate.name === "funding");
    if (!funding || funding.passed === true) {
      summary.skipped += 1;
      continue;
    }
    candidates.push(listing);
  }

  if (candidates.length === 0) return summary;
  // Rotate the bounded verification window between six-hour scan intervals.
  // Without a cursor, a persistently deferred first page can starve every later task.
  const interval = Math.floor(now.getTime() / TASKMARKET_ESCROW_SCAN_INTERVAL_MS);
  const start = (interval * MAX_TASKMARKET_ESCROW_CHECKS_PER_SCAN) % candidates.length;
  const selected = Array.from(
    { length: Math.min(MAX_TASKMARKET_ESCROW_CHECKS_PER_SCAN, candidates.length) },
    (_, index) => candidates[(start + index) % candidates.length],
  );
  summary.skipped += candidates.length - selected.length;
  summary.examined = selected.length;
  const groups = new Map();
  for (const listing of selected) {
    const chainId = Number(listing.chainId);
    if (!groups.has(chainId)) groups.set(chainId, []);
    groups.get(chainId).push(listing);
  }

  for (const [chainId, group] of groups) {
    const network = TASKMARKET_NETWORKS[chainId];
    let head;
    let activeRpcUrl;
    try {
      const endpoints = rpcEndpoints(network.chainId === 8453 ? rpcUrl : null, network);
      const chainResult = await rpcCallWithFallback(
        endpoints, "eth_chainId", [], fetchImpl, network, network.chainId,
      );
      const headResult = await rpcCallWithFallback(
        [chainResult.endpoint, ...endpoints.filter(url => url !== chainResult.endpoint)],
        "eth_blockNumber",
        [],
        fetchImpl,
        network,
      );
      head = headResult.result;
      activeRpcUrl = headResult.endpoint;
    } catch (error) {
      const reason = deferredRpcReason(error, network);
      if (reason.endsWith("_chain_id_mismatch")) {
        summary.failed += group.length;
        summary.failed_reasons.rpc_chain_id_mismatch =
          (summary.failed_reasons.rpc_chain_id_mismatch ?? 0) + group.length;
      } else {
        summary.deferred += group.length;
        summary.deferred_reasons[reason] = (summary.deferred_reasons[reason] ?? 0) + group.length;
      }
      continue;
    }

    const results = [];
    for (let offset = 0; offset < group.length; offset += MAX_TASKMARKET_ESCROW_RPC_CONCURRENCY) {
      const batch = group.slice(offset, offset + MAX_TASKMARKET_ESCROW_RPC_CONCURRENCY);
      const checked = await Promise.all(batch.map(async listing => ({
        listing,
        result: await verifyTaskmarketEscrow(listing, {
          rpcUrl: activeRpcUrl, fetchImpl, latestBlock: head,
        }),
      })));
      results.push(...checked);
    }
    const assessedAt = now.toISOString();
    for (const { listing, result } of results) {
      if (result.status === "VERIFIED") {
        try {
          const persisted = await persistFundingProof(database, listing, result, assessedAt);
          if (persisted) summary.verified += 1;
          else summary.skipped += 1;
        } catch {
          summary.failed += 1;
        }
      } else if (result.status === "DEFERRED") {
        summary.deferred += 1;
        const reason = safeReason(result.reason ?? "verification_deferred");
        summary.deferred_reasons[reason] = (summary.deferred_reasons[reason] ?? 0) + 1;
      } else {
        summary.failed += 1;
        const reason = safeReason(result.reason ?? "verification_failed");
        summary.failed_reasons[reason] = (summary.failed_reasons[reason] ?? 0) + 1;
      }
    }
  }
  summary.status = summary.deferred > 0 || summary.failed > 0 ? "PARTIAL" : "SUCCEEDED";
  return summary;
}
