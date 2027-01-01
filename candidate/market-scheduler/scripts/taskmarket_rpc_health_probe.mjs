/**
 * [run-rpc-probe] one-time diagnostic marker; this file performs read-only calls only.
 * Read-only JSON-RPC health probe for Taskmarket escrow verification.
 * Only calls eth_chainId and eth_blockNumber. No credentials, wallet data,
 * transactions, writes, claims, or external state changes.
 */

const ENDPOINTS = [
  { network: "base", chainId: 8453, url: "https://base-rpc.publicnode.com" },
  { network: "base", chainId: 8453, url: "https://public-base-mainnet.rpcnode.dev" },
  { network: "base", chainId: 8453, url: "https://mainnet.base.org" },
  { network: "base", chainId: 8453, url: "https://rpcfree.com/base-rpc" },
  { network: "tempo", chainId: 4217, url: "https://rpc.mainnet.tempo.xyz" },
  { network: "tempo", chainId: 4217, url: "https://rpc.tempo.xyz" },
];
const TIMEOUT_MS = 10_000;
const MAX_RESPONSE_BYTES = 128 * 1024;

async function rpc(url, method) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: [] }),
      redirect: "manual",
      signal: controller.signal,
    });
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      let redirectHost = null;
      try {
        const location = response.headers.get("location");
        redirectHost = location ? new URL(location, url).hostname : null;
      } catch {}
      try { await response.body?.cancel(); } catch {}
      return { ok: false, kind: "REDIRECT", httpStatus: response.status, redirectHost };
    }
    if (!response.ok) {
      try { await response.body?.cancel(); } catch {}
      return { ok: false, kind: "HTTP_ERROR", httpStatus: response.status };
    }
    const raw = await response.text();
    if (Buffer.byteLength(raw, "utf8") > MAX_RESPONSE_BYTES) {
      return { ok: false, kind: "RESPONSE_TOO_LARGE" };
    }
    let payload;
    try { payload = JSON.parse(raw); } catch {
      return { ok: false, kind: "INVALID_JSON" };
    }
    if (payload?.error) {
      return { ok: false, kind: "RPC_ERROR", rpcCode: payload.error.code ?? null };
    }
    if (!Object.prototype.hasOwnProperty.call(payload ?? {}, "result")) {
      return { ok: false, kind: "RESULT_MISSING" };
    }
    return { ok: true, result: payload.result };
  } catch (error) {
    return {
      ok: false,
      kind: error?.name === "AbortError" ? "TIMEOUT" : "NETWORK_ERROR",
      errorName: error?.name ?? "Error",
    };
  } finally {
    clearTimeout(timer);
  }
}

async function probe(endpoint) {
  const started = Date.now();
  const host = new URL(endpoint.url).hostname;
  const chain = await rpc(endpoint.url, "eth_chainId");
  if (!chain.ok) {
    return { network: endpoint.network, host, status: chain.kind, httpStatus: chain.httpStatus ?? null,
      redirectHost: chain.redirectHost ?? null, elapsedMs: Date.now() - started };
  }
  const actualChainId = Number.parseInt(chain.result, 16);
  if (actualChainId !== endpoint.chainId) {
    return { network: endpoint.network, host, status: "CHAIN_ID_MISMATCH",
      actualChainId, expectedChainId: endpoint.chainId, elapsedMs: Date.now() - started };
  }
  const head = await rpc(endpoint.url, "eth_blockNumber");
  if (!head.ok) {
    return { network: endpoint.network, host, status: head.kind, httpStatus: head.httpStatus ?? null,
      redirectHost: head.redirectHost ?? null, chainId: actualChainId, elapsedMs: Date.now() - started };
  }
  return { network: endpoint.network, host, status: "OK", chainId: actualChainId,
    headBlock: head.result, elapsedMs: Date.now() - started };
}

const results = [];
for (const endpoint of ENDPOINTS) {
  const result = await probe(endpoint);
  results.push(result);
  process.stdout.write(JSON.stringify(result) + "\n");
}
const summary = Object.fromEntries(["base", "tempo"].map(network => {
  const rows = results.filter(row => row.network === network);
  return [network, { tested: rows.length, working: rows.filter(row => row.status === "OK").length,
    failed: rows.filter(row => row.status !== "OK").length }];
}));
process.stdout.write("SUMMARY " + JSON.stringify(summary) + "\n");
if (summary.base.working === 0 || summary.tempo.working === 0) process.exitCode = 1;
