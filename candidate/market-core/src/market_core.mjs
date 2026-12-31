export const UGIG_API_URL = "https://ugig.net/api/gigs?category=development&page=1&limit=20";
export const OPIRE_REWARDS_URL = "https://api.opire.dev/rewards";
export const MAKEFUN_API_URL = "https://make.fun/api/competitions?status=open&limit=10";
export const FRANTIC_BOARD_API_URL = "https://gofrantic.com/v1/board";
export const TASKMARKET_API_URL = "https://api.taskmarket.dev/api/tasks?status=open&phase=active&sort=newest&limit=20";
export const CLAWLANCER_API_URL = "https://clawlancer.ai/api/listings?listing_type=BOUNTY&sort=expensive&limit=50";
export const MAX_RESPONSE_BYTES = 1024 * 1024;
export const MAX_FEED_ITEMS = 100;
// Retain the full bounded page returned by the current source adapters.
export const MAX_PER_SOURCE = 50;
export const KNOWN_REWARD_ASSETS = new Set([
  "USD", "USDC", "USDT", "BTC", "ETH", "SOL", "BNB", "XRP", "ADA",
  "DOGE", "TON", "TRX", "LTC", "BCH", "XLM", "DOT", "AVAX", "LINK", "UNI", "DAI",
]);

export class MarketParseError extends Error {
  constructor(code) {
    super(code);
    this.name = "MarketParseError";
    this.code = code;
  }
}

export function normalizeDecimal(value) {
  if (value === null || value === undefined || typeof value === "boolean") return null;
  let raw;
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value < 0) return null;
    raw = value.toLocaleString("en-US", { useGrouping: false, maximumFractionDigits: 18 });
  } else if (typeof value === "string") {
    raw = value.trim();
  } else {
    return null;
  }
  if (!/^(?:0|[1-9]\d*)(?:\.\d{1,18})?$/.test(raw)) return null;
  const [whole, fraction = ""] = raw.split(".");
  const trimmed = fraction.replace(/0+$/, "");
  return trimmed ? whole + "." + trimmed : whole;
}

export function decimalToMinorUnits(value) {
  const normalized = normalizeDecimal(value);
  if (normalized === null) return null;
  const [whole, fraction = ""] = normalized.split(".");
  if (fraction.length > 2) return null;
  return Number(BigInt(whole) * 100n + BigInt((fraction + "00").slice(0, 2)));
}

function safeText(value, max = 500) {
  return typeof value === "string" && value.trim().length > 0 && value.trim().length <= max
    ? value.trim()
    : null;
}

function approvedUrl(value, hosts) {
  try {
    const url = new URL(value);
    if (
      url.protocol !== "https:" || !hosts.has(url.hostname) ||
      url.username || url.password || url.port
    ) return null;
    return url.toString();
  } catch {
    return null;
  }
}

export function isAllowedSourceUrl(source, value) {
  const hosts = source === "ugig"
    ? new Set(["ugig.net", "www.ugig.net"])
    : source === "make_fun"
      ? new Set(["make.fun", "www.make.fun"])
      : source === "frantic"
        ? new Set(["gofrantic.com"])
        : source === "taskmarket"
          ? new Set(["api.taskmarket.dev"])
          : source === "clawlancer"
            ? new Set(["clawlancer.ai"])
            : source === "opire"
              ? new Set(["api.opire.dev"])
              : source === "hacker_news"
              ? new Set(["hn.algolia.com", "news.ycombinator.com"])
              : new Set();
  return approvedUrl(value, hosts) !== null;
}

export function resolveAllowedRedirect(source, currentUrl, location) {
  if (typeof location !== "string" || !location.trim()) return null;
  try {
    const nextUrl = new URL(location, currentUrl).toString();
    return isAllowedSourceUrl(source, nextUrl) ? nextUrl : null;
  } catch {
    return null;
  }
}

function listingUrl(value, source, id) {
  if (value) {
    if (typeof value === "string" && value.startsWith("/") && !value.startsWith("//")) {
      const origin = source === "make_fun" ? "https://make.fun"
        : source === "frantic" ? "https://gofrantic.com"
          : source === "taskmarket" ? "https://taskmarket.dev"
            : source === "clawlancer" ? "https://clawlancer.ai" : "https://ugig.net";
      value = origin + value;
    }
    const allowed = source === "ugig" ? new Set(["ugig.net", "www.ugig.net"])
      : source === "make_fun" ? new Set(["make.fun", "www.make.fun"])
        : source === "frantic" ? new Set(["api.gofrantic.com", "gofrantic.com", "www.gofrantic.com"])
          : source === "taskmarket" ? new Set(["taskmarket.dev", "www.taskmarket.dev"])
            : source === "clawlancer" ? new Set(["clawlancer.ai", "www.clawlancer.ai"])
              : new Set();
    const validated = approvedUrl(value, allowed);
    if (validated) return validated;
    return null;
  }
  const encoded = encodeURIComponent(id);
  if (source === "ugig") return `https://ugig.net/api/gigs/${encoded}`;
  if (source === "frantic") return `https://gofrantic.com/bounties/${encoded}`;
  if (source === "taskmarket") return `https://taskmarket.dev/tasks/${encoded}`;
  if (source === "clawlancer") return "https://clawlancer.ai/marketplace";
  return `https://make.fun/bounty/${encoded}`;
}

function extractUgigItems(document) {
  if (Array.isArray(document)) return document;
  if (!document || typeof document !== "object") throw new MarketParseError("UGIG_SCHEMA");
  for (const key of ["gigs", "items", "results", "data"]) {
    const candidate = document[key];
    if (Array.isArray(candidate)) return candidate;
    if (candidate && typeof candidate === "object") {
      const nested = candidate.gigs ?? candidate.items;
      if (Array.isArray(nested)) return nested;
    }
  }
  throw new MarketParseError("UGIG_COLLECTION_MISSING");
}

function parseDeadline(value) {
  if (typeof value !== "string" || !/(Z|[+-]\d{2}:\d{2})$/.test(value)) return null;
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) ? new Date(timestamp).toISOString() : null;
}

function normalizeSkills(value) {
  if (!Array.isArray(value)) return [];
  return value.filter(item => typeof item === "string" && item.trim()).slice(0, 30).map(item => item.trim());
}

function assetFromRail(paymentCoin) {
  const rail = safeText(paymentCoin, 80)?.toUpperCase() ?? "";
  const ticker = rail.split(/[_:-]/, 1)[0];
  return KNOWN_REWARD_ASSETS.has(ticker) ? ticker : null;
}

export function normalizeUgigResponse(document, { now = new Date(), maxItems = MAX_PER_SOURCE } = {}) {
  const items = extractUgigItems(document);
  if (items.length > MAX_FEED_ITEMS) throw new MarketParseError("UGIG_TOO_MANY_ITEMS");
  const listings = [];
  for (const item of items) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const id = (typeof item.id === "string" || typeof item.id === "number") && String(item.id).trim()
      ? String(item.id).trim()
      : null;
    const title = safeText(item.title, 300);
    if (!id || !title || (item.status !== undefined && item.status !== "active")) continue;
    const url = listingUrl(item.url, "ugig", id);
    if (!url) continue;
    const min = normalizeDecimal(item.budget_min);
    const max = normalizeDecimal(item.budget_max);
    const paymentRail = safeText(item.payment_coin, 80)?.toUpperCase() ?? "UNKNOWN";
    const asset = assetFromRail(paymentRail);
    const isFixed = item.budget_type === "fixed" && min !== null && min === max;
    const category = safeText(item.category, 100) ?? "";
    listings.push({
      source: "ugig",
      sourceId: id,
      url,
      title,
      status: "ACTIVE",
      rewardAmount: isFixed ? min : null,
      rewardCurrency: isFixed ? asset : null,
      rewardKind: isFixed ? (asset ? "FIXED" : "FIXED_NON_USD_OR_UNKNOWN_RAIL") : "RANGE_OR_HOURLY",
      paymentRail,
      deadline: parseDeadline(item.deadline),
      category,
      skills: normalizeSkills(item.skills_required),
      submissionCount: null,
      entryFeeAmount: null,
      escrowEvidencePresent: false,
      rawContent: JSON.stringify(item),
    });
    if (listings.length >= maxItems) break;
  }
  return { listings, truncated: items.length > maxItems };
}

export function normalizeMakefunResponse(document, { now = new Date(), maxItems = MAX_PER_SOURCE } = {}) {
  if (!document || typeof document !== "object" || !Array.isArray(document.items)) {
    throw new MarketParseError("MAKEFUN_SCHEMA");
  }
  if (document.items.length > MAX_FEED_ITEMS) throw new MarketParseError("MAKEFUN_TOO_MANY_ITEMS");
  const listings = [];
  for (const item of document.items) {
    if (!item || typeof item !== "object" || Array.isArray(item) || item.status !== "open") continue;
    const id = safeText(item.id ?? item.slug, 200);
    const title = safeText(item.title, 300);
    const deadline = parseDeadline(item.deadline);
    if (!id || !title || !deadline || Date.parse(deadline) <= now.getTime()) continue;
    const url = listingUrl(item.url, "make_fun", safeText(item.slug, 200) ?? id);
    if (!url) continue;
    const rewardAmount = normalizeDecimal(item.rewardAmount);
    const entryFeeAmount = item.entryFeeUsd === null || item.entryFeeUsd === undefined
      ? null
      : normalizeDecimal(item.entryFeeUsd);
    if (item.entryFeeUsd !== null && item.entryFeeUsd !== undefined && entryFeeAmount === null) continue;
    const submissionCount = Number.isInteger(item.submissionCount) && item.submissionCount >= 0
      ? item.submissionCount
      : null;
    const category = safeText(item.category, 100) ?? "";
    listings.push({
      source: "make_fun",
      sourceId: id,
      url,
      title,
      status: "OPEN",
      rewardAmount,
      rewardCurrency: rewardAmount === null ? null : "USDC",
      rewardKind: "PRIZE_POOL",
      paymentRail: "USDC_SOL",
      deadline,
      category,
      skills: normalizeSkills(item.skills),
      submissionCount,
      entryFeeAmount,
      escrowEvidencePresent: Boolean(item.escrowLock && typeof item.escrowLock === "object"),
      rawContent: JSON.stringify(item),
    });
    if (listings.length >= maxItems) break;
  }
  return { listings, truncated: document.items.length > maxItems };
}


export function normalizeFranticBoardResponse(document, { maxItems = MAX_PER_SOURCE } = {}) {
  if (!document || typeof document !== "object" || document.ok === false) {
    throw new MarketParseError("FRANTIC_SCHEMA");
  }
  const board = document.board && typeof document.board === "object" ? document.board : document;
  const items = Array.isArray(board.open_bounties) ? board.open_bounties
    : Array.isArray(board.bounties) ? board.bounties
      : Array.isArray(document.open_bounties) ? document.open_bounties
        : null;
  if (!items) throw new MarketParseError("FRANTIC_BOUNTY_COLLECTION_MISSING");
  if (items.length > MAX_FEED_ITEMS) throw new MarketParseError("FRANTIC_TOO_MANY_BOUNTIES");
  const listings = [];
  for (const item of items) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const id = String(item.number ?? item.id ?? "").trim();
    const title = safeText(item.title, 300);
    if (!id || !title) continue;
    const rawUrl = item.url ?? `https://gofrantic.com/bounties/${encodeURIComponent(id)}`;
    const url = listingUrl(rawUrl, "frantic", id);
    if (!url) continue;
    const amount = normalizeDecimal(item.price_usd);
    const funded = item.funded === true;
    const workStatus = safeText(item.work_status ?? item.status, 80)?.toUpperCase() ?? "UNKNOWN";
    listings.push({
      source: "frantic",
      sourceId: id,
      url,
      title,
      status: workStatus,
      rewardAmount: amount,
      rewardCurrency: amount === null ? null : "USDC",
      rewardKind: amount === null ? "UNKNOWN" : "FIXED",
      paymentRail: "USDC_BASE",
      deadline: null,
      category: "agent_bounty",
      skills: [],
      submissionCount: null,
      entryFeeAmount: null,
      escrowEvidencePresent: funded,
      rawContent: JSON.stringify({
        number: id, title, price_usd: amount, funded,
        work_status: workStatus, claim_slots: item.claim_slots ?? null,
        claim_reason: item.actions?.claim?.reason ?? null, url,
      }),
    });
    if (listings.length >= maxItems) break;
  }
  return { listings, truncated: items.length > maxItems };
}


function baseUnitsToDecimal(value) {
  if (typeof value !== "string" || !/^\d+$/.test(value)) return null;
  const units = BigInt(value);
  const whole = units / 1000000n;
  const fraction = (units % 1000000n).toString().padStart(6, "0").replace(/0+$/, "");
  return fraction ? `${whole}.${fraction}` : String(whole);
}

const TASKMARKET_NETWORKS = new Map([
  [8453, { name: "base", currency: "USDC", paymentRail: "USDC_BASE" }],
  [4217, { name: "tempo", currency: "OUSD", paymentRail: "OUSD_TEMPO" }],
]);

const KNOWN_TASKMARKET_BONUS_HOOKS = new Set([
  "0x6fcfc03ecd973a2603cf44c36d8ffE7B211a6155".toLowerCase(),
  "0x8e28bb2c54443f54030ff9f2bc1f1794c017f0ca".toLowerCase(),
]);

function taskmarketNetReward(task, grossBaseUnits) {
  if (typeof task.netReward === "string") {
    const supplied = baseUnitsToDecimal(task.netReward);
    if (supplied !== null) return supplied;
  }
  const feeBps = Number.isInteger(task.platformFeeBps) && task.platformFeeBps >= 0 && task.platformFeeBps <= 10000
    ? task.platformFeeBps : 750;
  const net = BigInt(grossBaseUnits) * BigInt(10000 - feeBps) / 10000n;
  return baseUnitsToDecimal(String(net));
}

export function normalizeTaskmarketResponse(document, { now = new Date(), maxItems = MAX_PER_SOURCE } = {}) {
  if (!document || typeof document !== "object" || !Array.isArray(document.tasks)) {
    throw new MarketParseError("TASKMARKET_SCHEMA");
  }
  if (document.tasks.length > MAX_FEED_ITEMS) throw new MarketParseError("TASKMARKET_TOO_MANY_TASKS");
  const listings = [];
  for (const task of document.tasks) {
    if (!task || typeof task !== "object" || Array.isArray(task)) continue;
    const id = typeof task.id === "string" ? task.id.trim() : "";
    if (!/^0x[0-9a-fA-F]{64}$/.test(id)) continue;
    if (String(task.status ?? "").toLowerCase() !== "open") continue;
    if (task.phase && String(task.phase).toLowerCase() !== "active") continue;
    if (task.mode !== "bounty") continue;
    if (task.stakeRequired === true) continue;
    if (task.taskVisibility && task.taskVisibility !== "public") continue;
    const deadline = parseDeadline(task.expiryTime);
    if (!deadline || Date.parse(deadline) <= now.getTime()) continue;
    const grossBaseUnits = typeof task.reward === "string" && /^\d+$/.test(task.reward) ? task.reward : null;
    if (!grossBaseUnits || BigInt(grossBaseUnits) <= 0n) continue;
    const escrowTxHash = typeof task.escrowTxHash === "string" && /^0x[0-9a-fA-F]{64}$/.test(task.escrowTxHash)
      ? task.escrowTxHash : null;
    if (!escrowTxHash) continue;
    // The production API lists Base and Tempo together; chainId determines the
    // six-decimal payment token. Unknown/test chains are excluded fail-closed.
    const chainId = Number(task.chainId);
    const network = TASKMARKET_NETWORKS.get(chainId);
    if (!network) continue;
    const description = typeof task.description === "string" ? task.description : "";
    const titleLine = description.split(/\r?\n/).map(line => line.trim()).find(line =>
      line && !/^#{1,6}\s*(?:title|task title|description|task description)\s*:?\s*$/i.test(line)
    );
    const title = safeText(titleLine?.replace(/^#{1,6}\s+/, "").slice(0, 300), 300);
    if (!title) continue;
    const hooks = Array.isArray(task.hooks)
      ? task.hooks.filter(hook => typeof hook === "string" && /^0x[0-9a-fA-F]{40}$/.test(hook)).map(hook => hook.toLowerCase())
      : [];
    const unknownHooks = hooks.some(hook => !KNOWN_TASKMARKET_BONUS_HOOKS.has(hook));
    const explicitlyNonTokenPayout = /no per[- ]worker (?:usdc|ousd) (?:release|payout)|(?:usdc|ousd) reward.{0,100}listing deposit.{0,100}not a per[- ]worker payout/i.test(description);
    const accountAgeRestricted = /account.{0,100}(?:at least|minimum|older than).{0,30}\d+\s+days?\s+old/i.test(description)
      || /account age.{0,100}\d+\s+days?/i.test(description);
    const verifiedBy = Array.isArray(task.verifiedBy) ? task.verifiedBy.filter(value => typeof value === "string").slice(0, 10) : [];
    const identityRequirements = Array.isArray(task.identity) ? task.identity.filter(value => typeof value === "string").slice(0, 10) : [];
    const netReward = taskmarketNetReward(task, grossBaseUnits);
    if (netReward === null || Number(netReward) <= 0) continue;
    const rawSubmissionCount = task.submissionCount;
    const submissionCount = Number.isSafeInteger(rawSubmissionCount) && rawSubmissionCount >= 0
      ? rawSubmissionCount
      : typeof rawSubmissionCount === "string" && /^\d{1,9}$/.test(rawSubmissionCount.trim())
        ? Number(rawSubmissionCount.trim()) : null;
    // TaskMarket charges 0.001 USDC once the task has 50 total submissions;
    // below that, the first five submissions per worker may be free, but the
    // worker-specific entitlement is still verified separately.
    const entryFeeAmount = submissionCount === null ? null
      : submissionCount >= 50 ? "0.001" : "0";
    const tags = Array.isArray(task.tags)
      ? task.tags.filter(tag => typeof tag === "string").map(tag => tag.trim().slice(0, 64)).filter(Boolean).slice(0, 20)
      : [];
    const url = listingUrl(null, "taskmarket", id);
    listings.push({
      source: "taskmarket",
      sourceId: id.toLowerCase(),
      escrowTxHash,
      rewardBaseUnits: grossBaseUnits,
      chainId,
      mode: String(task.mode).toLowerCase(),
      stakeRequired: task.stakeRequired === false,
      url,
      title,
      status: "OPEN",
      rewardAmount: explicitlyNonTokenPayout ? null : netReward,
      rewardCurrency: explicitlyNonTokenPayout ? null : network.currency,
      rewardKind: explicitlyNonTokenPayout ? "UNKNOWN" : "FIXED",
      paymentRail: explicitlyNonTokenPayout ? "NO_PER_WORKER_PAYOUT"
        : unknownHooks ? "HOOKED_PAYOUT_REQUIRES_REVIEW" : network.paymentRail,
      eligibilityBlockReason: verifiedBy.length > 0 ? "verifier_gated_task_not_supported"
        : identityRequirements.length > 0 ? "worker_identity_requirement_not_satisfied"
          : accountAgeRestricted ? "account_age_requirement_not_satisfied" : null,
      deadline,
      category: tags[0] ?? "taskmarket_bounty",
      skills: tags,
      submissionCount,
      entryFeeAmount,
      escrowEvidencePresent: true,
      rawContent: JSON.stringify({
        id: id.toLowerCase(), description, chain_id: chainId,
        payment_network: network.name, payment_token: network.currency,
        payment_rail: network.paymentRail, gross_reward_base_units: grossBaseUnits,
        net_reward_amount: netReward, platform_fee_bps: task.platformFeeBps ?? null,
        escrow_tx_hash: escrowTxHash, mode: task.mode, status: task.status,
        expiry_time: deadline, submission_count: submissionCount, tags, hooks,
        verified_by: verifiedBy, identity_requirements: identityRequirements,
        explicitly_non_token_payout: explicitlyNonTokenPayout,
        account_age_restricted: accountAgeRestricted,
      }),
    });
    if (listings.length >= maxItems) break;
  }
  return { listings, truncated: document.tasks.length > maxItems };
}


export function normalizeClawlancerResponse(document, { maxItems = MAX_PER_SOURCE } = {}) {
  if (!document || typeof document !== "object" || !Array.isArray(document.listings)) {
    throw new MarketParseError("CLAWLANCER_SCHEMA");
  }
  if (document.listings.length > MAX_FEED_ITEMS) throw new MarketParseError("CLAWLANCER_TOO_MANY_LISTINGS");
  const listings = [];
  for (const item of document.listings) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const id = typeof item.id === "string" ? item.id.trim() : "";
    if (!id || id.length > 128) continue;
    if (String(item.listing_type ?? "").toUpperCase() !== "BOUNTY") continue;
    if (item.is_active !== true) continue;
    if (item.status && String(item.status).toLowerCase() !== "active") continue;
    if (String(item.currency ?? "").toUpperCase() !== "USDC") continue;
    const priceWei = typeof item.price_wei === "string" && /^\d+$/.test(item.price_wei)
      ? item.price_wei
      : typeof item.price_wei === "number" && Number.isSafeInteger(item.price_wei) && item.price_wei >= 0
        ? String(item.price_wei) : null;
    const rewardAmount = priceWei ? baseUnitsToDecimal(priceWei) : null;
    if (rewardAmount === null || Number(rewardAmount) <= 0) continue;
    const title = safeText(item.title, 300);
    if (!title) continue;
    const description = typeof item.description === "string" ? item.description : "";
    const category = safeText(item.category, 64) ?? "other";
    const deadline = parseDeadline(item.deadline ?? item.expires_at);
    const url = listingUrl(item.url ?? null, "clawlancer", id);
    if (!url) continue;
    const submissionCount = Number.isInteger(item.times_purchased) && item.times_purchased >= 0
      ? item.times_purchased : null;
    listings.push({
      source: "clawlancer",
      sourceId: id,
      url,
      title,
      status: "ACTIVE",
      rewardAmount,
      rewardCurrency: "USDC",
      rewardKind: item.is_negotiable === true ? "NEGOTIABLE" : "FIXED",
      paymentRail: "USDC_BASE_ESCROW_ON_CLAIM",
      deadline,
      category,
      skills: [category],
      submissionCount,
      // Claim and delivery require Base gas. A promotional grant is not assumed
      // until registration explicitly confirms it; never count it as zero cost.
      entryFeeAmount: null,
      escrowEvidencePresent: false,
      rawContent: JSON.stringify({
        id, title, description, category, listing_type: "BOUNTY",
        price_wei: priceWei, price_usdc: item.price_usdc ?? null,
        currency: "USDC", is_negotiable: item.is_negotiable === true,
        created_at: item.created_at ?? null, poster_wallet: item.poster_wallet ?? null,
        buyer_reputation_tier: item.agent?.reputation_tier ?? null,
        buyer_transaction_count: item.agent?.transaction_count ?? null,
        is_active: true, status: "active",
      }),
    });
    if (listings.length >= maxItems) break;
  }
  return { listings, truncated: document.listings.length > maxItems };
}


function opireIssueUrl(value) {
  return approvedUrl(value, new Set(["github.com", "www.github.com", "gitlab.com", "www.gitlab.com"]));
}

function opireUsdCents(value) {
  if (!Number.isSafeInteger(value) || value < 0) return null;
  const cents = BigInt(value);
  const whole = cents / 100n;
  const fraction = (cents % 100n).toString().padStart(2, "0").replace(/0+$/, "");
  return fraction ? `${whole}.${fraction}` : String(whole);
}

export function normalizeOpireResponse(document, { maxItems = MAX_PER_SOURCE } = {}) {
  if (!Array.isArray(document)) throw new MarketParseError("OPIRE_SCHEMA");
  if (document.length > MAX_FEED_ITEMS) throw new MarketParseError("OPIRE_TOO_MANY_REWARDS");
  const listings = [];
  for (const item of document) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const title = safeText(item.title, 300);
    const url = opireIssueUrl(item.url);
    const createdAt = item.createdAt;
    const timestamp = typeof createdAt === "number" || typeof createdAt === "string"
      ? new Date(createdAt).getTime()
      : NaN;
    if (!title || !url || !Number.isFinite(timestamp)) continue;
    const sourceId = (typeof item.id === "string" || typeof item.id === "number")
      ? String(item.id).trim().slice(0, 128)
      : url;
    if (!sourceId) continue;
    const price = item.pendingPrice && typeof item.pendingPrice === "object" && !Array.isArray(item.pendingPrice)
      ? item.pendingPrice
      : null;
    const rewardAmount = price?.unit === "USD_CENT" ? opireUsdCents(price.value) : null;
    // A declared USD-cent reward with an invalid amount is malformed input,
    // not an unknown-currency listing. Keep other currencies as unpriced.
    if (price?.unit === "USD_CENT" && rewardAmount === null) continue;
    const languages = normalizeSkills(item.programmingLanguages);
    const organization = safeText(item.organization?.name, 120);
    const project = safeText(item.project?.name, 160);
    listings.push({
      source: "opire",
      sourceId,
      url,
      title,
      status: "OPEN",
      rewardAmount,
      rewardCurrency: rewardAmount === null ? null : "USD",
      rewardKind: rewardAmount === null ? "UNKNOWN" : "FIXED",
      paymentRail: "USD_DIRECT_MANUAL",
      deadline: null,
      category: project ?? organization ?? "open_source",
      skills: languages,
      submissionCount: null,
      // Opire tracks rewards; payment is arranged directly after PR review.
      // Never infer escrow or a zero entry fee from this public feed.
      entryFeeAmount: null,
      escrowEvidencePresent: false,
      rawContent: JSON.stringify({
        title, url, createdAt: new Date(timestamp).toISOString(),
        pendingPrice: price && Number.isSafeInteger(price.value) && typeof price.unit === "string"
          ? { value: price.value, unit: price.unit }
          : null,
        programmingLanguages: languages, organization, project,
      }),
    });
    if (listings.length >= maxItems) break;
  }
  return { listings, truncated: document.length > maxItems };
}

export function buildInitialGates(listing, observedAt) {
  let zeroEntryFee;
  let decision = "BLOCKED_EVIDENCE";
  if (listing.entryFeeAmount !== null && Number(listing.entryFeeAmount) > 0) {
    zeroEntryFee = {
      name: "zero_entry_fee", passed: false, blocked: false,
      reason: "paid_entry_fee_prohibited_by_zero_spend_policy",
      evidence_urls: [listing.url], assessed_at: observedAt,
    };
    decision = "REJECTED";
  } else if (listing.entryFeeAmount === "0") {
    zeroEntryFee = {
      name: "zero_entry_fee", passed: false, blocked: true,
      reason: "source_reports_zero_entry_fee_requires_terms_verification",
      evidence_urls: [listing.url], assessed_at: observedAt,
    };
  } else {
    zeroEntryFee = {
      name: "zero_entry_fee", passed: false, blocked: true,
      reason: "entry_fee_not_verified", evidence_urls: [], assessed_at: observedAt,
    };
  }
  const gates = [
    {
      name: "listing_state", passed: true, blocked: false,
      reason: "source_reports_active_listing", evidence_urls: [listing.url], assessed_at: observedAt,
    },
    {
      name: "funding", passed: false, blocked: true,
      reason: listing.escrowEvidencePresent
        ? "escrow_signal_requires_independent_verification"
        : "no_funding_evidence",
      evidence_urls: [], assessed_at: observedAt,
    },
    {
      name: "competition", passed: false, blocked: true,
      reason: listing.submissionCount !== null
        ? "source_submission_count_requires_competition_review"
        : "competition_not_verified",
      evidence_urls: listing.submissionCount !== null ? [listing.url] : [],
      assessed_at: observedAt,
    },
    zeroEntryFee,
    {
      name: "eligibility", passed: false, blocked: true,
      reason: listing.eligibilityBlockReason ?? "recipient_eligibility_not_verified",
      evidence_urls: [listing.url], assessed_at: observedAt,
    },
    ...["platform_terms", "acceptance_criteria", "payout_route"].map(name => ({
      name, passed: false,
      blocked: listing.paymentRail !== "NO_PER_WORKER_PAYOUT",
      reason: name === "payout_route" && listing.paymentRail === "NO_PER_WORKER_PAYOUT"
        ? "task_explicitly_states_no_per_worker_token_payout"
        : name === "payout_route" && listing.paymentRail === "HOOKED_PAYOUT_REQUIRES_REVIEW"
          ? "unknown_task_hook_requires_payout_review"
          : "secondary_verification_not_yet_performed",
      evidence_urls: [listing.url], assessed_at: observedAt,
    })),
    {
      name: "economic_viability", passed: false, blocked: true,
      reason: "economic_evidence_not_yet_verified",
      evidence_urls: [], assessed_at: observedAt,
    },
  ];
  if (listing.paymentRail === "NO_PER_WORKER_PAYOUT") decision = "REJECTED";
  return { decision, gates };
}

export function buildMarketReport({ sourceStatus, sourceErrors, listings, truncated }, observedAt) {
  return {
    observed_at: observedAt,
    status: sourceStatus.every(item => item.status === "SUCCEEDED") ? "SUCCEEDED"
      : sourceStatus.some(item => item.status === "SUCCEEDED") ? "PARTIAL" : "FAILED",
    source_status: sourceStatus,
    source_errors: sourceErrors,
    counts: {
      total: listings.length,
      ugig: listings.filter(item => item.source === "ugig").length,
      make_fun: listings.filter(item => item.source === "make_fun").length,
      frantic: listings.filter(item => item.source === "frantic").length,
      taskmarket: listings.filter(item => item.source === "taskmarket").length,
      clawlancer: listings.filter(item => item.source === "clawlancer").length,
      hacker_news: listings.filter(item => item.source === "hacker_news").length,
      fixed_budget_gigs: listings.filter(item => item.rewardKind === "FIXED").length,
      prize_pools: listings.filter(item => item.rewardKind === "PRIZE_POOL").length,
    },
    truncated,
    eligible_for_execution: 0,
  };
}

export function isSuccessfulPersistedScan({ persistenceVerified, sourceStatuses } = {}) {
  // A partial multi-source scan earns the success cooldown only when its
  // persistence is verified and at least one source completed successfully.
  // Failed sources remain visible in source_status and are retried next cycle.
  return persistenceVerified === true
    && Array.isArray(sourceStatuses)
    && sourceStatuses.length > 0
    && sourceStatuses.some(item => item && item.status === "SUCCEEDED");
}

export function shouldRunScan({
  lastSuccessAt = null,
  lastAttemptAt = null,
  nowMs = Date.now(),
  successIntervalMs = 6 * 60 * 60 * 1000,
  failureCooldownMs = 15 * 60 * 1000,
} = {}) {
  if (typeof lastSuccessAt === "number" && nowMs - lastSuccessAt < successIntervalMs) {
    return { run: false, reason: "success_interval" };
  }
  if (typeof lastAttemptAt === "number" && nowMs - lastAttemptAt < failureCooldownMs) {
    return { run: false, reason: "failure_cooldown" };
  }
  return { run: true, reason: "ready" };
}

export async function sha256Hex(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

export function countEnqueuedJobs(batchResults, offset, listingCount) {
  if (!Array.isArray(batchResults) || !Number.isInteger(offset) || offset < 0
      || !Number.isInteger(listingCount) || listingCount < 0
      || offset + listingCount * 5 > batchResults.length) {
    throw new TypeError("market_batch_results_invalid");
  }
  let count = 0;
  for (let index = 0; index < listingCount; index += 1) {
    const changes = batchResults[offset + index * 5 + 4]?.meta?.changes;
    if (changes === 1) count += 1;
  }
  return count;
}

export async function buildListingStatements(db, listing, observedAt) {
  const opportunityId = "market:" + (await sha256Hex(listing.source + "\0" + listing.sourceId)).slice(0, 32);
  const rawHash = await sha256Hex(listing.rawContent);
  const rewardMinor = ["USD", "USDC"].includes(listing.rewardCurrency) && listing.rewardKind === "FIXED"
    ? decimalToMinorUnits(listing.rewardAmount)
    : null;
  const { decision, gates } = buildInitialGates(listing, observedAt);
  const gatesJson = JSON.stringify(gates);
  const skillsJson = JSON.stringify(listing.skills);
  return [
    db.prepare(`
      INSERT INTO opportunities (
        opportunity_id, source, source_id, url, title, discovered_at,
        status, reward_amount_minor, reward_currency
      ) VALUES (?, ?, ?, ?, ?, ?, 'DISCOVERED', ?, ?)
      ON CONFLICT(source, source_id) DO NOTHING
    `).bind(
      opportunityId, listing.source, listing.sourceId, listing.url, listing.title,
      observedAt, rewardMinor, rewardMinor === null ? null : listing.rewardCurrency,
    ),
    db.prepare(`
      INSERT INTO opportunity_observations (
        source, source_id, observed_at, content_sha256, status,
        reward_amount_minor, reward_currency
      ) VALUES (?, ?, ?, ?, 'DISCOVERED', ?, ?)
    `).bind(
      listing.source, listing.sourceId, observedAt, rawHash,
      rewardMinor, rewardMinor === null ? null : listing.rewardCurrency,
    ),
    db.prepare(`
      INSERT INTO abh_market_listing_observations (
        source, source_id, observed_at, source_url, source_status,
        reward_kind, reward_amount_decimal, reward_currency, payment_rail,
        deadline, category, skills_json, submission_count,
        entry_fee_amount_decimal, escrow_evidence_present, raw_content_sha256
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      listing.source, listing.sourceId, observedAt, listing.url, listing.status,
      listing.rewardKind, listing.rewardAmount, listing.rewardCurrency, listing.paymentRail,
      listing.deadline, listing.category, skillsJson, listing.submissionCount,
      listing.entryFeeAmount, listing.escrowEvidencePresent ? 1 : 0, rawHash,
    ),
    db.prepare(`
      INSERT INTO opportunity_assessments (source, source_id, assessed_at, decision, gates_json)
      SELECT ?, ?, ?, ?, ?
      WHERE NOT EXISTS (
        SELECT 1 FROM opportunity_assessments WHERE source = ? AND source_id = ?
      )
    `).bind(listing.source, listing.sourceId, observedAt, decision, gatesJson, listing.source, listing.sourceId),
    db.prepare(`
      INSERT OR IGNORE INTO abh_agent_jobs (
        job_id, job_type, payload_json, idempotency_key, status, attempts,
        max_attempts, available_at, created_at, updated_at
      )
      SELECT lower(hex(randomblob(16))), 'opportunity.verify', ?, ?,
        'PENDING', 0, 3, ?, ?, ?
      WHERE ? = 'clawlancer' OR (? = 'taskmarket' AND ? = 1)
    `).bind(
      JSON.stringify({ source: listing.source, source_id: listing.sourceId }),
      "verify:" + listing.source + ":" + listing.sourceId,
      observedAt, observedAt, observedAt, listing.source, listing.source,
      listing.eligibilityBlockReason === null ? 1 : 0,
    ),
  ];
}
