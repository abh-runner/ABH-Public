import test from "node:test";
import assert from "node:assert/strict";
import { runWalletDepositMonitor, BASE_USDC, SOLANA_USDC_MINT, BASE_TRANSFER_TOPIC } from "../src/wallet_monitor.mjs";

class FakeDB {
  constructor(wallets) { this.wallets=wallets; this.cursors=new Map(); this.observations=new Map(); this.runs=[]; }
  prepare(sql) {
    let params=[];
    const self=this;
    return {
      bind(...values) { params=values; return this; },
      async all() { return {results:self.wallets}; },
      async first() {
        if (sql.includes("SELECT cursor_value")) {
          const key=`${params[0]}:${params[1]}`;
          return self.cursors.has(key) ? {cursor_value:self.cursors.get(key)} : null;
        }
        return null;
      },
      async run() {
        if (sql.includes("INSERT INTO abh_wallet_chain_cursors")) self.cursors.set(`${params[0]}:${params[1]}`,params[2]);
        else if (sql.includes("DELETE FROM abh_wallet_chain_cursors")) self.cursors.delete(`${params[0]}:${params[1]}`);
        else if (sql.includes("INSERT OR IGNORE INTO abh_wallet_deposit_observations")) {
          const key=`${params[2]}:${params[3]}:${params[4]}`;
          if (self.observations.has(key)) return {meta:{changes:0}};
          self.observations.set(key,{params}); return {meta:{changes:1}};
        } else if (sql.includes("INSERT INTO abh_wallet_monitor_runs")) self.runs.push(params);
        return {meta:{changes:1}};
      }
    };
  }
}
const json = value => new Response(JSON.stringify({jsonrpc:"2.0",id:1,result:value}), {status:200,headers:{"content-type":"application/json"}});
const baseWallet={wallet_id:"base-1",network:"base",asset:"USDC",address:"0x475A775a5CD50ADA493Ce50E4a4f692D59031908",created_at:"2026-11-23T00:00:00.000Z"};
const solWallet={wallet_id:"sol-1",network:"solana",asset:"USDC",address:"A6n3qJeC9uFhhuWKorekXVFof7KBZTXNuGaG1zkdKubY",created_at:"2026-11-23T00:00:00.000Z"};

test("Base watcher baselines safely then records native USDC Transfer logs", async()=>{
  const db=new FakeDB([baseWallet]); let latest="0x100"; let logs=[];
  const fetchImpl=async(_url,init)=>{ assert.equal(_url,"https://base-rpc.publicnode.com"); const req=JSON.parse(init.body); if(req.method==="eth_getBlockByNumber") return json({number:latest}); if(req.method==="eth_getLogs") return json(logs); throw new Error(req.method); };
  const first=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(first.status,"SUCCEEDED"); assert.equal(first.outcomes[0].baseline,true); assert.equal(db.observations.size,0);
  latest="0x110";
  logs=[{blockNumber:"0xf0",blockHash:"0x"+"a".repeat(64),transactionHash:"0x"+"b".repeat(64),logIndex:"0x2",data:"0xf4240",topics:[BASE_TRANSFER_TOPIC,"0x"+"c".repeat(64),"0x"+baseWallet.address.slice(2).toLowerCase().padStart(64,"0")]}];
  const second=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:06:00.000Z"});
  assert.equal(second.deposits_recorded,1); assert.equal(db.observations.size,1);
  const stored=[...db.observations.values()][0].params;
  assert.equal(stored[2],"base"); assert.equal(stored[8],"1000000"); assert.equal(stored[9],33);
  assert.equal(BASE_USDC,"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
});


test("Base watcher follows bounded same-host HTTPS RPC redirects without weakening the host boundary", async()=>{
  for (const status of [301,302,307,308]) {
    const db=new FakeDB([baseWallet]);
    const seen=[];
    const fetchImpl=async(url,init)=>{
      seen.push(url);
      if(url==="https://base-rpc.publicnode.com") {
        return new Response("",{status,headers:{location:"/rpc"}});
      }
      assert.equal(url,"https://base-rpc.publicnode.com/rpc");
      const req=JSON.parse(init.body);
      if(req.method==="eth_getBlockByNumber") return json({number:"0x100"});
      throw new Error(req.method);
    };
    const result=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
    assert.equal(result.status,"SUCCEEDED");
    assert.deepEqual(seen,[
      "https://base-rpc.publicnode.com",
      "https://base-rpc.publicnode.com/rpc",
    ]);
  }
});

test("Base watcher falls back to a second no-key RPC when the primary is rate-limited", async()=>{
  const db=new FakeDB([baseWallet]);
  const seen=[];
  const fetchImpl=async(url,init)=>{
    seen.push(url);
    if(url==="https://base-rpc.publicnode.com") return new Response("",{status:302,headers:{location:"https://redirected.invalid/"}});
    const req=JSON.parse(init.body);
    if(req.method==="eth_getBlockByNumber") return json({number:"0x100"});
    throw new Error(req.method);
  };
  const result=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.status,"SUCCEEDED");
  assert.deepEqual(seen,[
    "https://base-rpc.publicnode.com",
    "https://public-base-mainnet.rpcnode.dev",
  ]);
});

test("Solana watcher records finalized positive native USDC balance deltas", async()=>{
  const db=new FakeDB([solWallet]); const tokenAccount="TokenAccount111111111111111111111111111111";
  const fetchImpl=async(_url,init)=>{
    assert.equal(_url,"https://rpc.nodeflare.app/solana/public");
    const req=JSON.parse(init.body);
    if(req.method==="getTokenAccountsByOwner") return json({value:[{pubkey:tokenAccount,account:{}}]});
    if(req.method==="getSignaturesForAddress") return json([{signature:"sig-1",slot:99,blockTime:1795392000,err:null}]);
    if(req.method==="getTransaction") return json({slot:99,meta:{preTokenBalances:[{accountIndex:1,mint:SOLANA_USDC_MINT,owner:solWallet.address,uiTokenAmount:{amount:"0",decimals:6}}],postTokenBalances:[{accountIndex:1,mint:SOLANA_USDC_MINT,owner:solWallet.address,uiTokenAmount:{amount:"2500000",decimals:6}}]},transaction:{message:{accountKeys:[{pubkey:"payer"},{pubkey:tokenAccount}]}}});
    throw new Error(req.method);
  };
  const result=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.deposits_recorded,1); assert.equal(db.observations.size,1);
  const stored=[...db.observations.values()][0].params;
  assert.equal(stored[2],"solana"); assert.equal(stored[8],"2500000");
});

test("Solana RPC responses above the requested page limit fail closed", async()=>{
  const db=new FakeDB([solWallet]); const tokenAccount="TokenAccount111111111111111111111111111111";
  const fetchImpl=async(_url,init)=>{
    const req=JSON.parse(init.body);
    if(req.method==="getTokenAccountsByOwner") return json({value:[{pubkey:tokenAccount}]});
    if(req.method==="getSignaturesForAddress") return json(Array.from({length:1000},(_,i)=>({signature:`sig-${i}`})));
    throw new Error(req.method);
  };
  const result=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.status,"FAILED"); assert.equal(result.outcomes[0].error_kind,"SOLANA_SIGNATURES_OVER_LIMIT");
  assert.equal(db.observations.size,0); assert.equal(db.cursors.size,0);
});


test("Solana signature backlog is paged across scheduled runs without losing older signatures", async()=>{
  const db=new FakeDB([solWallet]); const tokenAccount="TokenAccount111111111111111111111111111111";
  let page=0;
  const fetchImpl=async(_url,init)=>{
    const req=JSON.parse(init.body);
    if(req.method==="getTokenAccountsByOwner") return json({value:[{pubkey:tokenAccount}]});
    if(req.method==="getSignaturesForAddress") {
      page++;
      if(page===1) return json(Array.from({length:10},(_,i)=>({
        signature:`sig-new-${10-i}`,slot:200-i,blockTime:1795392000,err:null,
      })));
      assert.equal(req.params[1].before,"sig-new-1");
      assert.equal(req.params[1].until,undefined);
      return json([
        {signature:"sig-old-2",slot:100,blockTime:1700000000,err:null},
        {signature:"sig-old-1",slot:99,blockTime:1700000000,err:null},
      ]);
    }
    if(req.method==="getTransaction") return json(null);
    throw new Error(req.method);
  };
  const first=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(first.status,"SUCCEEDED");
  assert.equal(db.cursors.get(`sol-1:solana:usdc:${tokenAccount}:last`),"__EMPTY__");
  assert.equal(db.cursors.get(`sol-1:solana:usdc:${tokenAccount}:backlog_before`),"sig-new-1");
  assert.equal(db.cursors.get(`sol-1:solana:usdc:${tokenAccount}:backlog_target`),"sig-new-10");
  const second=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:07:00.000Z"});
  assert.equal(second.status,"SUCCEEDED");
  assert.equal(db.cursors.get(`sol-1:solana:usdc:${tokenAccount}:last`),"sig-new-10");
  assert.equal(db.cursors.has(`sol-1:solana:usdc:${tokenAccount}:backlog_before`),false);
  assert.equal(db.cursors.has(`sol-1:solana:usdc:${tokenAccount}:backlog_target`),false);
});


test("Solana watcher falls back to the secondary no-key RPC when the primary is rate-limited", async()=>{
  const db=new FakeDB([solWallet]);
  const seen=[];
  const fetchImpl=async(url,init)=>{
    seen.push(url);
    if(url==="https://rpc.nodeflare.app/solana/public" || url==="https://solana-rpc.publicnode.com") return new Response("rate limited",{status:429});
    if(url==="https://public-solana-mainnet.rpcnode.dev") return new Response("blocked",{status:403});
    const req=JSON.parse(init.body);
    if(req.method==="getTokenAccountsByOwner") return json({value:[]});
    throw new Error(req.method);
  };
  const result=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.status,"SUCCEEDED");
  assert.deepEqual(seen,[
    "https://rpc.nodeflare.app/solana/public",
    "https://solana-rpc.publicnode.com",
    "https://public-solana-mainnet.rpcnode.dev",
    "https://api.mainnet.solana.com",
  ]);
});

test("Render wallet status probe exposes only admin-secret presence and D1 readiness", async()=>{
  const db=new FakeDB([]);
  const fetchImpl=async(url,init)=>{
    assert.equal(url,"https://abh-python-scout-xt4h.onrender.com/wallets/status");
    assert.equal(init.method,"GET");
    return new Response(JSON.stringify({
      service:"abh-python-scout",
      wallet_admin_secret_configured:false,
      d1_status:"CONNECTED",
    }),{status:200,headers:{"content-type":"application/json"}});
  };
  const result=await runWalletDepositMonitor({
    DB:db, RENDER_SCOUT_URL:"https://abh-python-scout-xt4h.onrender.com",
  },{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.deepEqual(result.render_status,{
    status:"SUCCEEDED",wallet_admin_secret_configured:false,d1_status:"CONNECTED",
  });
  assert.equal(db.runs.length,1);
  assert.match(db.runs[0][4],/"wallet_admin_secret_configured":false/);
});

test("wallet monitor preserves safe error class names for RPC diagnostics", async()=>{
  const db=new FakeDB([baseWallet]);
  const fetchImpl=async()=>{ throw new TypeError("fetch failed"); };
  const result=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.status,"FAILED");
  assert.equal(result.outcomes[0].error_kind,"TypeError");
});

test("Base watcher falls back to public no-key RPC when configured RPC returns unauthorized", async()=>{
  const db=new FakeDB([baseWallet]);
  const seen=[];
  const fetchImpl=async(url,init)=>{
    seen.push(url);
    if(url==="https://private-rpc.example/rpc") return new Response("unauthorized",{status:401});
    const req=JSON.parse(init.body);
    if(req.method==="eth_getBlockByNumber") return json({number:"0x100"});
    throw new Error(req.method);
  };
  const result=await runWalletDepositMonitor({DB:db,BASE_RPC_URL:"https://private-rpc.example/rpc"},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.status,"SUCCEEDED");
  assert.deepEqual(seen,[
    "https://private-rpc.example/rpc",
    "https://base-rpc.publicnode.com",
  ]);
});

test("Solana watcher falls back to public no-key RPC when configured RPC returns unauthorized", async()=>{
  const db=new FakeDB([solWallet]);
  const seen=[];
  const fetchImpl=async(url,init)=>{
    seen.push(url);
    if(url==="https://private-rpc.example/solana") return new Response("unauthorized",{status:401});
    const req=JSON.parse(init.body);
    if(req.method==="getTokenAccountsByOwner") return json({value:[]});
    throw new Error(req.method);
  };
  const result=await runWalletDepositMonitor({DB:db,SOLANA_RPC_URL:"https://private-rpc.example/solana"},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.status,"SUCCEEDED");
  assert.deepEqual(seen,[
    "https://private-rpc.example/solana",
    "https://rpc.nodeflare.app/solana/public",
  ]);
});


test("Base watcher reaches final no-key RPC after earlier public providers fail", async()=>{
  const db=new FakeDB([baseWallet]);
  const seen=[];
  const fetchImpl=async(url,init)=>{
    seen.push(url);
    if(url!=="https://rpcfree.com/base-rpc") return new Response("rate limited",{status:429});
    const req=JSON.parse(init.body);
    if(req.method==="eth_getBlockByNumber") return json({number:"0x100"});
    throw new Error(req.method);
  };
  const result=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.status,"SUCCEEDED");
  assert.equal(seen.at(-1),"https://rpcfree.com/base-rpc");
  assert.equal(seen.length,4);
});

test("Solana watcher reaches final no-key RPC after earlier public providers fail", async()=>{
  const db=new FakeDB([solWallet]);
  const seen=[];
  const fetchImpl=async(url,init)=>{
    seen.push(url);
    if(url!=="https://moltnode.ag/solana") return new Response("blocked",{status:403});
    const req=JSON.parse(init.body);
    if(req.method==="getTokenAccountsByOwner") return json({value:[]});
    throw new Error(req.method);
  };
  const result=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.status,"SUCCEEDED");
  assert.equal(seen.at(-1),"https://moltnode.ag/solana");
  assert.equal(seen.length,5);
});


test("Solana monitor records sanitized per-provider failures when all RPC endpoints are rate-limited", async()=>{
  const db=new FakeDB([solWallet]);
  const seen=[];
  const fetchImpl=async(url)=>{
    seen.push(url);
    return new Response("rate limited",{status:429});
  };
  const result=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.status,"FAILED");
  assert.equal(result.outcomes[0].error_kind,"RPC_HTTP_429");
  assert.deepEqual(result.outcomes[0].rpc_attempts,[
    {provider_host:"rpc.nodeflare.app",error_kind:"RPC_HTTP_429"},
    {provider_host:"solana-rpc.publicnode.com",error_kind:"RPC_HTTP_429"},
    {provider_host:"public-solana-mainnet.rpcnode.dev",error_kind:"RPC_HTTP_429"},
    {provider_host:"api.mainnet.solana.com",error_kind:"RPC_HTTP_429"},
    {provider_host:"moltnode.ag",error_kind:"RPC_HTTP_429"},
  ]);
  assert.equal(seen.length,5);
  const persisted=JSON.parse(db.runs.at(-1)[4]);
  assert.deepEqual(persisted.wallets[0].rpc_attempts,result.outcomes[0].rpc_attempts);
  assert.equal(JSON.stringify(persisted).includes(solWallet.address),false);
  assert.equal(JSON.stringify(persisted).includes("https://"),false);
});

test("Base watcher falls back to the next public RPC when the primary returns HTTP 405", async()=>{
  const db=new FakeDB([baseWallet]);
  const seen=[];
  const fetchImpl=async(url,init)=>{
    seen.push(url);
    if(url==="https://base-rpc.publicnode.com") return new Response("method not allowed",{status:405});
    assert.equal(url,"https://public-base-mainnet.rpcnode.dev");
    const req=JSON.parse(init.body);
    if(req.method==="eth_getBlockByNumber") return json({number:"0x100"});
    throw new Error(req.method);
  };
  const result=await runWalletDepositMonitor({DB:db},{fetchImpl,now:"2026-11-23T00:01:00.000Z"});
  assert.equal(result.status,"SUCCEEDED");
  assert.deepEqual(seen,[
    "https://base-rpc.publicnode.com",
    "https://public-base-mainnet.rpcnode.dev",
  ]);
  assert.equal(db.cursors.get("base-1:base:usdc:logs"),"256");
});
