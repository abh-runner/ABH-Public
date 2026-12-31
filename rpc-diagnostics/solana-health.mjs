// Bounded, no-key Solana JSON-RPC health probe.
// One read-only request per public endpoint; never uses wallet addresses or credentials.
const endpoints = [
  "https://rpc.nodeflare.app/solana/public",
  "https://solana-rpc.publicnode.com",
  "https://public-solana-mainnet.rpcnode.dev",
  "https://api.mainnet.solana.com",
  "https://moltnode.ag/solana",
];

for (const endpoint of endpoints) {
  const host = new URL(endpoint).hostname;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  let result;
  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getHealth", params: [] }),
      redirect: "manual",
      signal: controller.signal,
    });
    const retryAfter = response.headers.get("retry-after");
    let rpcErrorCode = null;
    let rpcResult = null;
    if (response.ok) {
      try {
        const body = await response.json();
        rpcErrorCode = Number.isInteger(body?.error?.code) ? body.error.code : null;
        rpcResult = body?.result === "ok" ? "ok" : body?.result === undefined ? null : "other";
      } catch {
        rpcResult = "invalid_json";
      }
    }
    result = {
      host,
      http_status: response.status,
      retry_after: retryAfter && /^[0-9]{1,6}$/.test(retryAfter) ? retryAfter : null,
      rpc_error_code: rpcErrorCode,
      rpc_result: rpcResult,
    };
  } catch (error) {
    result = { host, http_status: null, error_kind: error?.name === "AbortError" ? "timeout" : "network_error" };
  } finally {
    clearTimeout(timeout);
  }
  console.log(JSON.stringify(result));
}
