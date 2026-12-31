export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const SOLANA_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export const BASE_TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

const MAX_BASE_BLOCK_RANGE = 2_000n;
const SOLANA_SIGNATURE_LIMIT = 10;
const MAX_SOLANA_TOKEN_ACCOUNTS = 2;
const BASE_RPC_ENDPOINTS = [
  "https://base-rpc.publicnode.com",
  "https://public-base-mainnet.rpcnode.dev",
  "https://mainnet.base.org",
  // Last-resort no-key endpoint; supports eth_getLogs for read-only deposit scans.
  "https://rpcfree.com/base-rpc",
];
const SOLANA_RPC_ENDPOINTS = [
  "https://rpc.nodeflare.app/solana/public",
  "https://solana-rpc.publicnode.com",
  "https://public-solana-mainnet.rpcnode.dev",
  "https://api.mainnet.solana.com",
  // Last-resort no-key endpoint with automatic upstream failover.
  "https://moltnode.ag/solana",
];
const RPC_TIMEOUT_MS = 12_000;

function codedError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function hexQuantity(value) {
  if (typeof value !== "string" || !/^0x[0-9a-f]+$/i.test(value)) throw codedError("INVALID_HEX_QUANTITY");
  return BigInt(value);
}

function evmTopicAddress(address) {
  if (!/^0x[a-fA-F0-9]{40}$/.test(address)) throw codedError("INVALID_BASE_WALLET_ADDRESS");
  return `0x${address.slice(2).toLowerCase().padStart(64, "0")}`;
}

async function boundedFetchJson(url, payload, fetchImpl) {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) throw codedError("RPC_URL_NOT_ALLOWED");
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), RPC_TIMEOUT_MS);
  try {
    let currentUrl = url;
    let currentParsedUrl = parsed;
    let response;
    for (let redirects = 0; ; redirects += 1) {
      response = await fetchImpl(currentUrl, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
        redirect: "manual",
      });
      if ([301, 302, 307, 308].includes(response.status)) {
        const location = response.headers.get("location");
        let target;
        try {
          if (!location || redirects >= 2) throw new Error("redirect_limit");
          target = new URL(location, currentParsedUrl);
        } catch {
          try { await response.body?.cancel(); } catch { /* Keep redirect rejection deterministic. */ }
          throw codedError("RPC_REDIRECT_REJECTED");
        }
        // Follow only HTTPS redirects to the same RPC host. Never forward a
        // JSON-RPC request or a configured endpoint's credentials cross-host.
        if (target.protocol !== "https:" ||
          target.hostname.toLowerCase() !== parsed.hostname.toLowerCase() ||
          target.username || target.password || target.port || target.hash) {
          try { await response.body?.cancel(); } catch { /* Keep redirect rejection deterministic. */ }
          throw codedError("RPC_REDIRECT_REJECTED");
        }
        try { await response.body?.cancel(); } catch { /* Continue with bounded redirect. */ }
        currentUrl = target.toString();
        currentParsedUrl = target;
        continue;
      }
      if (response.status >= 300 && response.status < 400) throw codedError("RPC_REDIRECT_REJECTED");
      break;
    }
    if (!response.ok) throw codedError(`RPC_HTTP_${response.status}`);
    const length = Number(response.headers.get("content-length") || 0);
    if (length > 2 * 1024 * 1024) throw codedError("RPC_RESPONSE_TOO_LARGE");
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > 2 * 1024 * 1024) throw codedError("RPC_RESPONSE_TOO_LARGE");
    let body;
    try { body = JSON.parse(text); } catch { throw codedError("RPC_INVALID_JSON"); }
    if (body?.error) throw codedError(`RPC_${String(body.error.code ?? "ERROR")}`);
    if (!("result" in body)) throw codedError("RPC_RESULT_MISSING");
    return body.result;
  } finally {
    clearTimeout(timeout);
  }
}

function jsonRpc(url, method, params, fetchImpl) {
  return boundedFetchJson(url, { jsonrpc: "2.0", id: 1, method, params }, fetchImpl);
}

function isRetryableRpcError(error) {
  // A stale/revoked credential on a configured RPC must not disable the
  // public no-key fallback endpoints. 401/403/429 and transient 5xx responses
  // are endpoint failures, not evidence that the wallet itself is invalid.
  return error?.name === "TypeError"
    || error?.code === "RPC_REDIRECT_REJECTED"
    // Some public gateways reject JSON-RPC POST with 405; treat that as an
    // endpoint-specific failure and continue to the next known HTTPS provider.
    || /^RPC_HTTP_(401|403|405|429|5[0-9][0-9])$/.test(String(error?.code ?? ""));
}

function rpcUrls(configuredUrl, defaults) {
  const configured = typeof configuredUrl === "string" ? configuredUrl.trim() : "";
  return [...new Set([...(configured ? [configured] : []), ...defaults])];
}

function rpcProviderHost(url) {
  try { return new URL(url).hostname; } catch { return "invalid_endpoint"; }
}

function attachRpcAttempts(error, attempts) {
  const wrapped = new Error(
    typeof error?.message === "string" ? error.message : "RPC_ENDPOINTS_UNAVAILABLE",
  );
  if (typeof error?.name === "string") wrapped.name = error.name;
  if (typeof error?.code === "string" || typeof error?.code === "number") {
    wrapped.code = error.code;
  }
  wrapped.rpc_attempts = attempts;
  return wrapped;
}

async function jsonRpcWithFallback(state, method, params, fetchImpl) {
  const endpoints = state.current
    ? [state.current, ...state.urls.filter(url => url !== state.current)]
    : state.urls;
  let lastError;
  const attempts = [];
  for (const url of endpoints) {
    try {
      const result = await jsonRpc(url, method, params, fetchImpl);
      state.current = url;
      return result;
    } catch (error) {
      lastError = error;
      attempts.push({
        provider_host: rpcProviderHost(url),
        error_kind: error?.code ?? error?.name ?? "ERROR",
      });
      if (!isRetryableRpcError(error)) throw attachRpcAttempts(error, attempts);
    }
  }
  throw attachRpcAttempts(lastError ?? codedError("RPC_ENDPOINTS_UNAVAILABLE"), attempts);
}

async function probeRenderWalletStatus(env, fetchImpl) {
  const configuredUrl = env.RENDER_SCOUT_URL;
  if (typeof configuredUrl !== "string" || !configuredUrl.trim()) {
    return { status: "SKIPPED", reason: "render_url_missing" };
  }
  let origin;
  try {
    const parsed = new URL(configuredUrl);
    if (parsed.protocol !== "https:" || !parsed.hostname.endsWith(".onrender.com")
      || parsed.username || parsed.password || parsed.port
      || parsed.pathname !== "/" || parsed.search || parsed.hash) {
      throw codedError("RENDER_STATUS_URL_NOT_ALLOWED");
    }
    origin = parsed.origin;
  } catch (error) {
    return { status: "FAILED", error_kind: error?.code ?? "RENDER_STATUS_URL_INVALID" };
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 65_000);
  try {
    const response = await fetchImpl(`${origin}/wallets/status`, {
      method: "GET",
      headers: { accept: "application/json" },
      redirect: "manual",
      signal: controller.signal,
    });
    if (!response.ok) return { status: "FAILED", error_kind: `RENDER_STATUS_HTTP_${response.status}` };
    let body;
    try { body = await response.json(); } catch {
      return { status: "FAILED", error_kind: "RENDER_STATUS_INVALID_JSON" };
    }
    if (body?.service !== "abh-python-scout"
      || typeof body.wallet_admin_secret_configured !== "boolean"
      || !["CONNECTED", "MISSING_CONFIG", "FAILED"].includes(body.d1_status)) {
      return { status: "FAILED", error_kind: "RENDER_STATUS_IDENTITY_OR_SCHEMA_MISMATCH" };
    }
    return {
      status: "SUCCEEDED",
      wallet_admin_secret_configured: body.wallet_admin_secret_configured,
      d1_status: body.d1_status,
    };
  } catch (error) {
    return { status: "FAILED", error_kind: error?.name === "AbortError" ? "RENDER_STATUS_TIMEOUT" : "RENDER_STATUS_UNREACHABLE" };
  } finally {
    clearTimeout(timeout);
  }
}

async function loadWallets(db) {
  const result = await db.prepare(`
    SELECT wallet_id, network, asset, address, created_at
    FROM abh_receiving_wallets
    WHERE enabled = 1 AND owner_confirmed = 1 AND asset = 'USDC'
      AND network IN ('base', 'solana')
    ORDER BY network, wallet_id
  `).all();
  return result.results ?? [];
}

async function getCursor(db, walletId, key) {
  const row = await db.prepare(`
    SELECT cursor_value FROM abh_wallet_chain_cursors
    WHERE wallet_id = ? AND cursor_key = ? LIMIT 1
  `).bind(walletId, key).first();
  return row?.cursor_value ?? null;
}

async function setCursor(db, walletId, key, value, now) {
  await db.prepare(`
    INSERT INTO abh_wallet_chain_cursors (wallet_id, cursor_key, cursor_value, updated_at)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(wallet_id, cursor_key) DO UPDATE SET
      cursor_value = excluded.cursor_value, updated_at = excluded.updated_at
  `).bind(walletId, key, String(value), now).run();
}

async function deleteCursor(db, walletId, key) {
  await db.prepare("DELETE FROM abh_wallet_chain_cursors WHERE wallet_id = ? AND cursor_key = ?")
    .bind(walletId, key).run();
}

async function recordObservation(db, observation) {
  const result = await db.prepare(`
    INSERT OR IGNORE INTO abh_wallet_deposit_observations (
      observation_id, wallet_id, network, asset, transaction_hash, event_index,
      block_number, block_hash, sender_address, amount_atomic, confirmations,
      observation_status, observed_at, evidence_json
    ) VALUES (?, ?, ?, 'USDC', ?, ?, ?, ?, ?, ?, ?, 'CONFIRMED', ?, ?)
  `).bind(
    crypto.randomUUID(), observation.walletId, observation.network,
    observation.transactionHash, observation.eventIndex, observation.blockNumber,
    observation.blockHash ?? null, observation.senderAddress ?? null,
    observation.amountAtomic, observation.confirmations, observation.observedAt,
    JSON.stringify(observation.evidence),
  ).run();
  return Number(result.meta?.changes ?? 0) === 1;
}

async function monitorBaseWallet(db, wallet, env, fetchImpl, now) {
  const rpcState = { urls: rpcUrls(env.BASE_RPC_URL, BASE_RPC_ENDPOINTS), current: null };
  const key = "base:usdc:logs";
  const finalizedBlock = await jsonRpcWithFallback(rpcState, "eth_getBlockByNumber", ["finalized", false], fetchImpl);
  if (!finalizedBlock || typeof finalizedBlock.number !== "string") {
    throw codedError("BASE_FINALIZED_BLOCK_UNAVAILABLE");
  }
  const safeHead = hexQuantity(finalizedBlock.number);
  let cursor = await getCursor(db, wallet.wallet_id, key);
  if (cursor === null) {
    await setCursor(db, wallet.wallet_id, key, safeHead.toString(), now);
    return { baseline: true, recorded: 0 };
  }
  const previous = BigInt(cursor);
  if (safeHead <= previous) return { baseline: false, recorded: 0 };
  const fromBlock = previous + 1n;
  const toBlock = safeHead < fromBlock + MAX_BASE_BLOCK_RANGE - 1n
    ? safeHead : fromBlock + MAX_BASE_BLOCK_RANGE - 1n;
  const logs = await jsonRpcWithFallback(rpcState, "eth_getLogs", [{
    address: BASE_USDC,
    fromBlock: `0x${fromBlock.toString(16)}`,
    toBlock: `0x${toBlock.toString(16)}`,
    topics: [BASE_TRANSFER_TOPIC, null, evmTopicAddress(wallet.address)],
  }], fetchImpl);
  if (!Array.isArray(logs)) throw codedError("BASE_LOGS_INVALID");
  let recorded = 0;
  for (const log of logs) {
    if (!log || !Array.isArray(log.topics) || log.topics.length < 3) continue;
    const blockNumber = hexQuantity(log.blockNumber);
    const amount = hexQuantity(log.data);
    if (amount <= 0n) continue;
    const from = `0x${String(log.topics[1]).slice(-40)}`;
    const index = Number(hexQuantity(log.logIndex));
    const confirmations = Number(safeHead - blockNumber + 1n);
    if (!/^0x[a-fA-F0-9]{64}$/.test(log.transactionHash ?? "") || !Number.isSafeInteger(index)) {
      throw codedError("BASE_LOG_ID_INVALID");
    }
    const added = await recordObservation(db, {
      walletId: wallet.wallet_id, network: "base", transactionHash: log.transactionHash,
      eventIndex: index, blockNumber: Number(blockNumber), blockHash: log.blockHash,
      senderAddress: from, amountAtomic: amount.toString(), confirmations, observedAt: now,
      evidence: { provider: new URL(rpcState.current).hostname, token_contract: BASE_USDC, safe_head: safeHead.toString() },
    });
    if (added) recorded += 1;
  }
  await setCursor(db, wallet.wallet_id, key, toBlock.toString(), now);
  return { baseline: false, recorded, scanned_to: toBlock.toString() };
}

function tokenBalanceAmount(balance, owner, mint) {
  if (!balance || balance.mint !== mint || (balance.owner && balance.owner !== owner)) return 0n;
  const raw = balance.uiTokenAmount?.amount;
  return typeof raw === "string" && /^\d+$/.test(raw) ? BigInt(raw) : 0n;
}

async function processSolanaSignatures(db, wallet, tokenAddress, signatures, rpcState, fetchImpl, now, minBlockTime = null) {
  let recorded = 0;
  for (const item of [...signatures].reverse()) {
    if (!item?.signature || item.err) continue;
    if (minBlockTime !== null && Number(item.blockTime ?? 0) < minBlockTime) continue;
    const tx = await jsonRpcWithFallback(rpcState, "getTransaction", [item.signature, {
      encoding: "jsonParsed", commitment: "finalized", maxSupportedTransactionVersion: 1,
    }], fetchImpl);
    const meta = tx?.meta;
    const accountKeys = tx?.transaction?.message?.accountKeys;
    if (!meta || !Array.isArray(accountKeys)) continue;
    const keyIndex = accountKeys.findIndex(entry => (typeof entry === "string" ? entry : entry?.pubkey) === tokenAddress);
    if (keyIndex < 0) continue;
    const pre = (meta.preTokenBalances ?? []).filter(x => x.accountIndex === keyIndex)
      .reduce((sum, x) => sum + tokenBalanceAmount(x, wallet.address, SOLANA_USDC_MINT), 0n);
    const post = (meta.postTokenBalances ?? []).filter(x => x.accountIndex === keyIndex)
      .reduce((sum, x) => sum + tokenBalanceAmount(x, wallet.address, SOLANA_USDC_MINT), 0n);
    const delta = post - pre;
    if (delta > 0n) {
      const added = await recordObservation(db, {
        walletId: wallet.wallet_id, network: "solana", transactionHash: item.signature,
        eventIndex: keyIndex, blockNumber: Number(tx.slot ?? item.slot ?? 0),
        blockHash: null, senderAddress: null, amountAtomic: delta.toString(),
        confirmations: 1, observedAt: now,
        evidence: { provider: new URL(rpcState.current).hostname, token_mint: SOLANA_USDC_MINT,
          token_account: tokenAddress, commitment: "finalized", slot: tx.slot ?? item.slot ?? null },
      });
      if (added) recorded += 1;
    }
  }
  return recorded;
}

async function monitorSolanaWallet(db, wallet, env, fetchImpl, now) {
  const rpcState = { urls: rpcUrls(env.SOLANA_RPC_URL, SOLANA_RPC_ENDPOINTS), current: null };
  const accounts = await jsonRpcWithFallback(rpcState, "getTokenAccountsByOwner", [
    wallet.address, { mint: SOLANA_USDC_MINT }, { encoding: "jsonParsed", commitment: "finalized" },
  ], fetchImpl);
  const tokenAccounts = accounts?.value;
  if (!Array.isArray(tokenAccounts)) throw codedError("SOLANA_TOKEN_ACCOUNTS_INVALID");
  if (tokenAccounts.length > MAX_SOLANA_TOKEN_ACCOUNTS) throw codedError("SOLANA_TOKEN_ACCOUNT_LIMIT");
  let recorded = 0;
  let baselined = 0;
  let remainingBudget = SOLANA_SIGNATURE_LIMIT;
  for (const account of tokenAccounts) {
    if (remainingBudget <= 0) break;
    const tokenAddress = account?.pubkey;
    if (typeof tokenAddress !== "string") continue;
    const baseKey = `solana:usdc:${tokenAddress}`;
    const lastKey = `${baseKey}:last`;
    const beforeKey = `${baseKey}:backlog_before`;
    const targetKey = `${baseKey}:backlog_target`;
    const last = await getCursor(db, wallet.wallet_id, lastKey);
    const backlogBefore = await getCursor(db, wallet.wallet_id, beforeKey);
    const backlogTarget = await getCursor(db, wallet.wallet_id, targetKey);
    const pageLimit = Math.min(SOLANA_SIGNATURE_LIMIT, remainingBudget);
    const initial = last === null || last === "__EMPTY__";
    const config = { limit: pageLimit, commitment: "finalized" };
    if (backlogBefore !== null && backlogTarget !== null) {
      config.before = backlogBefore;
      if (last && last !== "__EMPTY__") config.until = last;
    } else if (last && last !== "__EMPTY__") {
      config.until = last;
    }
    const signatures = await jsonRpcWithFallback(rpcState, "getSignaturesForAddress", [tokenAddress, config], fetchImpl);
    if (!Array.isArray(signatures)) throw codedError("SOLANA_SIGNATURES_INVALID");
    if (signatures.length > pageLimit) throw codedError("SOLANA_SIGNATURES_OVER_LIMIT");
    const minBlockTime = initial && Number.isFinite(Date.parse(wallet.created_at))
      ? Math.floor(Date.parse(wallet.created_at) / 1000) : null;
    recorded += await processSolanaSignatures(
      db, wallet, tokenAddress, signatures, rpcState, fetchImpl, now, minBlockTime,
    );
    remainingBudget -= signatures.length;
    const newest = signatures[0];
    const oldest = signatures[signatures.length - 1];
    if (backlogBefore !== null && backlogTarget !== null) {
      if (signatures.length >= pageLimit && oldest?.signature) {
        await setCursor(db, wallet.wallet_id, beforeKey, oldest.signature, now);
      } else {
        await setCursor(db, wallet.wallet_id, lastKey, backlogTarget, now);
        await deleteCursor(db, wallet.wallet_id, beforeKey);
        await deleteCursor(db, wallet.wallet_id, targetKey);
      }
    } else if (signatures.length >= pageLimit && newest?.signature && oldest?.signature) {
      if (initial && last === null) await setCursor(db, wallet.wallet_id, lastKey, "__EMPTY__", now);
      await setCursor(db, wallet.wallet_id, beforeKey, oldest.signature, now);
      await setCursor(db, wallet.wallet_id, targetKey, newest.signature, now);
    } else if (newest?.signature) {
      await setCursor(db, wallet.wallet_id, lastKey, newest.signature, now);
    } else if (initial && last === null) {
      await setCursor(db, wallet.wallet_id, lastKey, "__EMPTY__", now);
    }
    if (initial) baselined += 1;
  }
  return { baseline: baselined > 0, token_accounts: tokenAccounts.length, recorded, signatures_budget_remaining: remainingBudget };
}

export async function runWalletDepositMonitor(env, {
  fetchImpl = fetch,
  now = new Date().toISOString(),
} = {}) {
  const db = env.DB;
  const wallets = await loadWallets(db);
  const renderStatusPromise = probeRenderWalletStatus(env, fetchImpl);
  const runId = `wallet-monitor-${crypto.randomUUID()}`;
  let recorded = 0;
  let checked = 0;
  const outcomes = [];
  for (const wallet of wallets) {
    try {
      const outcome = wallet.network === "base"
        ? await monitorBaseWallet(db, wallet, env, fetchImpl, now)
        : await monitorSolanaWallet(db, wallet, env, fetchImpl, now);
      checked += 1;
      recorded += outcome.recorded ?? 0;
      outcomes.push({ network: wallet.network, status: "SUCCEEDED", ...outcome });
    } catch (error) {
      const failure = {
        network: wallet.network,
        status: "FAILED",
        error_kind: error?.code ?? error?.name ?? "ERROR",
      };
      if (Array.isArray(error?.rpc_attempts)) failure.rpc_attempts = error.rpc_attempts;
      outcomes.push(failure);
    }
  }
  const renderStatus = await renderStatusPromise;
  const failed = outcomes.filter(x => x.status === "FAILED").length;
  const status = failed === 0 ? "SUCCEEDED" : checked > 0 ? "PARTIAL" : "FAILED";
  await db.prepare(`
    INSERT INTO abh_wallet_monitor_runs (
      run_id, status, wallets_checked, deposits_recorded, outcomes_json, started_at, finished_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `).bind(runId, status, checked, recorded, JSON.stringify({ wallets: outcomes, render_status: renderStatus }), now, now).run();
  return { run_id: runId, status, wallets_checked: checked, deposits_recorded: recorded, render_status: renderStatus, outcomes };
}
