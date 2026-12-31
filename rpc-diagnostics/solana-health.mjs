// Bounded, no-key Solana JSON-RPC diagnostics.
// One health request per public endpoint, then one monitor-shaped read using
// the well-known System Program address (never an owner wallet address).
const endpoints = [
  "https://rpc.nodeflare.app/solana/public",
  "https://solana-rpc.publicnode.com",
  "https://public-solana-mainnet.rpcnode.dev",
  "https://api.mainnet.solana.com",
  "https://moltnode.ag/solana",
];
const systemProgram = "11111111111111111111111111111111";
const usdcMint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

async function probe(endpoint, method, params) {
  const host = new URL(endpoint).hostname;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      redirect: "manual",
      signal: controller.signal,
    });
    let rpcErrorCode = null;
    let resultShape = null;
    if (response.ok) {
      try {
        const body = await response.json();
        rpcErrorCode = Number.isInteger(body?.error?.code) ? body.error.code : null;
        if (method === "getHealth") resultShape = body?.result === "ok" ? "ok" : "other";
        if (method === "getTokenAccountsByOwner") {
          resultShape = Array.isArray(body?.result?.value)
            ? { token_accounts: body.result.value.length }
            : "invalid_result";
        }
      } catch {
        resultShape = "invalid_json";
      }
    }
    const retryAfter = response.headers.get("retry-after");
    return {
      host,
      method,
      http_status: response.status,
      retry_after: retryAfter && /^[0-9]{1,6}$/.test(retryAfter) ? retryAfter : null,
      rpc_error_code: rpcErrorCode,
      result: resultShape,
    };
  } catch (error) {
    return {
      host,
      method,
      http_status: null,
      error_kind: error?.name === "AbortError" ? "timeout" : "network_error",
    };
  } finally {
    clearTimeout(timeout);
  }
}

for (const endpoint of endpoints) {
  const health = await probe(endpoint, "getHealth", []);
  console.log(JSON.stringify(health));
  if (health.http_status === 200 && health.result === "ok") {
    const accounts = await probe(endpoint, "getTokenAccountsByOwner", [
      systemProgram,
      { mint: usdcMint },
      { encoding: "jsonParsed", commitment: "finalized" },
    ]);
    console.log(JSON.stringify(accounts));
  }
}
