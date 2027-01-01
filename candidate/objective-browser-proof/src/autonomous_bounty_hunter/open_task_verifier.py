"""Evidence-based check of whether a public source shows a real, currently available paid task.

Everything here is deterministic and offline: callers pass in page text, GitHub API
payloads, or an injected JSON fetcher. A task is only VERIFIED when availability, reward,
country eligibility, payout method, fees and net economics all come from primary sources.
Search or browser plumbing working proves nothing about an opportunity.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urlencode, urlparse

VERIFIED = "VERIFIED"
NOT_VERIFIED = "NOT_VERIFIED"
NOT_MET = "NOT_MET"

# ---------------------------------------------------------------- reward parsing
_AMOUNT = re.compile(
    r"(?:(?P<sym>[$\u20ac\u00a3])\s?(?P<a>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?))"
    r"|(?:(?P<b>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s?(?P<code>USDC|USDT|USD|EUR|GBP)\b)",
    re.I,
)
_REWARD_CONTEXT = re.compile(r"bount|reward|pay(?:s|ing|out|ment)?\b|paid|prize|earn|award", re.I)
_SYMBOL_CURRENCY = {"$": "USD", "\u20ac": "EUR", "\u00a3": "GBP"}
MAX_REWARD = Decimal("1000000")


def parse_rewards(text: str, *, limit: int = 10) -> list[dict[str, Any]]:
    """Amounts that sit next to a reward word. Bare prices elsewhere on a page are ignored."""
    found: list[dict[str, Any]] = []
    if not isinstance(text, str):
        return found
    for match in _AMOUNT.finditer(text[:60_000]):
        raw = match.group("a") or match.group("b") or ""
        currency = _SYMBOL_CURRENCY.get(match.group("sym") or "") or (match.group("code") or "").upper()
        window = text[max(0, match.start() - 40): match.end() + 40]
        if not _REWARD_CONTEXT.search(window):
            continue
        try:
            amount = Decimal(raw.replace(",", ""))
        except InvalidOperation:
            continue
        if not 0 < amount <= MAX_REWARD:
            continue
        found.append({"amount": str(amount), "currency": currency,
                      "excerpt": " ".join(window.split())[:160]})
        if len(found) >= limit:
            break
    return found


# ------------------------------------------------------------- page classification
_LISTING_SIGNALS = ("open tasks", "available tasks", "browse jobs", "jobs tab", "task board",
                    "available projects", "open positions", "open bounties", "active bounties")
_LOGIN_WALL = ("sign in to view", "log in to view", "login to view", "sign in to see",
               "sign up to see", "create an account to", "members only")
_POLICY_WORDS = ("terms", "privacy", "faq", "help", "docs", "pricing", "payout", "payment",
                 "withdraw", "fees", "legal", "support", "guidelines", "llms")
_DETAIL_ACTIONS = ("apply", "claim", "attempt", "start working", "accept task", "submit work")


def classify_source_page(*, url: str = "", title: str = "", text: str = "",
                         http_status: int = 200) -> dict[str, Any]:
    """Tell a platform page apart from a page that actually shows an open, rewarded task."""
    title = title if isinstance(title, str) else ""
    text = text if isinstance(text, str) else ""
    body = (title + " " + text).casefold()
    path = urlparse(url).path.casefold() if url else ""
    records = parse_rewards(title + "\n" + text)
    signals = [signal for signal in _LISTING_SIGNALS if signal in body]
    reasons: list[str] = []
    if isinstance(http_status, int) and http_status >= 400:
        kind = "NOT_FOUND"
        reasons.append(f"http_status_{http_status}")
    elif len(text.strip()) < 40:
        kind = "EMPTY"
    elif path in ("", "/") and url:
        kind = "PLATFORM_HOMEPAGE"
    elif any(phrase in body for phrase in _LOGIN_WALL):
        kind = "LOGIN_WALL"
    elif any(word in path or word in title.casefold() for word in _POLICY_WORDS):
        kind = "POLICY_PAGE"
    elif (records and signals and (not url or path not in ("", "/"))):
        kind = "TASK_LISTING"
    elif len(records) == 1 and any(action in body for action in _DETAIL_ACTIONS):
        kind = "TASK_DETAIL"
    else:
        kind = "PLATFORM_PAGE"
    if kind in {"PLATFORM_HOMEPAGE", "PLATFORM_PAGE", "POLICY_PAGE", "LOGIN_WALL"}:
        reasons.append("no rewarded task record on this page")
    return {"kind": kind, "listing_signals": signals, "reward_records": records[:5],
            "reasons": reasons, "is_open_task_evidence": kind in {"TASK_LISTING", "TASK_DETAIL"}}


# ------------------------------------------------------------ search-result filtering
_UNSAFE_HOST_WORDS = ("porn", "xvideos", "xnxx", "xxx", "sex", "casino", "betting")
_AUTH_PATH = ("login", "log-in", "signin", "sign-in", "register", "signup", "sign-up")


def search_result_rejection(url: str, title: str = "") -> str | None:
    parsed = urlparse(url) if isinstance(url, str) else None
    if parsed is None or parsed.scheme != "https" or not parsed.hostname:
        return "not_public_https_url"
    if parsed.username or parsed.password:
        return "credentials_in_url"
    host = parsed.hostname.casefold()
    haystack = host + " " + (title or "").casefold()
    if any(word in haystack for word in _UNSAFE_HOST_WORDS):
        return "unsafe_or_adult_content"
    if any(word in (parsed.path or "").casefold() for word in _AUTH_PATH):
        return "login_or_signup_page"
    return None


def filter_search_results(links: Iterable[Mapping[str, Any]], relevance: Callable[[str, str], dict[str, Any]],
                          ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split raw search links into kept results and rejected ones with the reason recorded."""
    kept: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for link in links:
        url = str(link.get("url", ""))
        title = str(link.get("title", ""))
        reason = search_result_rejection(url, title)
        if reason is None and relevance(url, title).get("status") == "IRRELEVANT":
            reason = "irrelevant_to_query"
        if reason:
            rejected.append({"url": url[:200], "title": title[:100], "reason": reason})
        else:
            kept.append({"url": url, "title": title})
    return kept, rejected


# ------------------------------------------------------- primary-source terms facts
_PAYOUT_CONTEXT = re.compile(r"payout|withdraw|paid|payment|cash ?out|receive", re.I)
_METHODS = ("PayPal", "Payoneer", "Stripe", "Wise", "Skrill", "bank transfer", "SEPA", "USDC",
            "USDT", "Bitcoin", "gift card")
_COUNTRY_LIST_CONTEXT = re.compile(
    r"supported countr|following countr|eligible countr|countries/regions|countries and regions|"
    r"available in the following|payouts? to the following", re.I)
_APPLICANT_CONTEXT = re.compile(
    r"applicant|resident|residency|citizen|worker|contributor|freelancer|employee", re.I)
_GLOBAL_APPLICANT_SCOPE = re.compile(
    r"(?:applicants?|residents?|workers?|contributors?|freelancers?)"
    r"[^.\n]{0,80}(?:worldwide|globally|from any country|anywhere)|"
    r"(?:worldwide|globally|from any country|anywhere)[^.\n]{0,80}"
    r"(?:applicants?|residents?|workers?|contributors?|freelancers?)", re.I)
_GLOBAL_PAYOUT_SCOPE = re.compile(
    r"(?:payouts?|withdrawals?|payments?)[^.\n]{0,100}(?:worldwide|globally|all countries|any country)|"
    r"(?:worldwide|globally|all countries|any country)[^.\n]{0,100}"
    r"(?:payouts?|withdrawals?|payments?)", re.I)
_EXCLUSION = re.compile(r"not (?:available|supported|eligible|permitted|accepted)|unavailable|"
                        r"prohibited|restricted|excluded|banned|may not", re.I)


def _intro_kind(window: str) -> str:
    """A country list introduced by payout wording is evidence about payout support, never about who may apply."""
    return "PAYOUT" if _PAYOUT_CONTEXT.search(window) else "GENERAL"


def _last_list_intro_kind(before: str) -> str | None:
    last = None
    for match in _COUNTRY_LIST_CONTEXT.finditer(before):
        last = match
    if last is None:
        return None
    return _intro_kind(before[max(0, last.start() - 60): last.end() + 80])


def _has_list_of_kind(text: str, kind: str) -> bool:
    return any(_intro_kind(text[max(0, m.start() - 60): m.end() + 80]) == kind
               for m in _COUNTRY_LIST_CONTEXT.finditer(text))


@dataclass(frozen=True)
class ActorContext:
    """Explicit, optional actor/account context; no physical-location inference or country default."""
    applicant_country_code: str | None = None
    applicant_country_name: str | None = None
    residency_country_code: str | None = None
    residency_country_name: str | None = None
    work_location_country_code: str | None = None
    work_location_country_name: str | None = None
    entity_jurisdiction_code: str | None = None
    entity_jurisdiction_name: str | None = None
    payout_country_code: str | None = None
    payout_country_name: str | None = None
    payout_provider: str | None = None
    payout_methods: tuple[str, ...] = ()
    payout_account_available: bool | None = None

    def __post_init__(self) -> None:
        for key in ("applicant_country_code", "residency_country_code",
                    "work_location_country_code", "entity_jurisdiction_code",
                    "payout_country_code"):
            value = getattr(self, key)
            if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[A-Z]{2}", value)):
                raise ValueError(key + "_must_be_iso_3166_alpha2")
        for key in ("applicant_country_name", "residency_country_name",
                    "work_location_country_name", "entity_jurisdiction_name",
                    "payout_country_name", "payout_provider"):
            value = getattr(self, key)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(key + "_must_be_nonempty")
        if not isinstance(self.payout_methods, tuple) or any(
            not isinstance(item, str) or not item.strip() for item in self.payout_methods
        ):
            raise ValueError("payout_methods_must_be_nonempty_strings")
        if self.payout_account_available is not None and not isinstance(self.payout_account_available, bool):
            raise ValueError("payout_account_available_must_be_boolean")


def _excerpt(text: str, start: int, end: int, pad: int = 80) -> str:
    return " ".join(text[max(0, start - pad): end + pad].split())[:240]


def _fact(status: str, source_url: str, *, value: Any = None, excerpt: str = "") -> dict[str, Any]:
    return {"status": status, "value": value, "excerpt": excerpt, "source_url": source_url}


def extract_terms_facts(text: str, url: str, official_hosts: Iterable[str], *,
                        actor_context: ActorContext | None = None) -> dict[str, dict[str, Any]]:
    """Extract primary-source facts without assuming any country or payment account."""
    text = text if isinstance(text, str) else ""
    host = (urlparse(url).hostname or "").casefold()
    hosts = [h.casefold() for h in official_hosts]
    primary = any(host == h or host.endswith("." + h) for h in hosts)
    ok = "VERIFIED_PRIMARY" if primary else "SECONDARY_UNVERIFIED"
    facts: dict[str, dict[str, Any]] = {}

    applicant_name = actor_context.applicant_country_name if actor_context else None
    applicant_code = actor_context.applicant_country_code if actor_context else None
    applicant_status, applicant_excerpt, applicant_scope = "UNKNOWN", "", "ACTOR_CONTEXT_REQUIRED"
    if applicant_name:
        hit = re.search(re.escape(applicant_name), text, re.I)
        if hit:
            before = text[max(0, hit.start() - 600):hit.start()]
            sentence = text[max(0, hit.start() - 180):hit.end() + 180]
            if _APPLICANT_CONTEXT.search(sentence) and _EXCLUSION.search(sentence):
                applicant_status = "EXCLUDED" if primary else "SECONDARY_UNVERIFIED"
                applicant_scope = "ACTOR_COUNTRY"
                applicant_excerpt = _excerpt(text, hit.start(), hit.end())
            elif _APPLICANT_CONTEXT.search(sentence) and (
                (_COUNTRY_LIST_CONTEXT.search(before) and _last_list_intro_kind(before) != "PAYOUT")
                or re.search(r"eligible|open to|accepts", sentence, re.I)
            ):
                applicant_status = ok
                applicant_scope = "ACTOR_COUNTRY"
                applicant_excerpt = _excerpt(text, hit.start(), hit.end())
        elif _has_list_of_kind(text, "GENERAL") and _APPLICANT_CONTEXT.search(text):
            applicant_status = "NOT_LISTED"
            applicant_excerpt = "an explicit applicant/resident country list does not name the supplied actor country"
    elif (global_hit := _GLOBAL_APPLICANT_SCOPE.search(text)) and not _EXCLUSION.search(
        text[max(0, global_hit.start() - 100):global_hit.end() + 100]
    ):
        applicant_status = ok
        applicant_scope = "GLOBAL"
        applicant_excerpt = _excerpt(text, global_hit.start(), global_hit.end())
    facts["applicant_eligibility"] = _fact(
        applicant_status, url,
        value={"scope": applicant_scope, "country_code": applicant_code, "country_name": applicant_name},
        excerpt=applicant_excerpt,
    )

    payout_name = actor_context.payout_country_name if actor_context else None
    payout_code = actor_context.payout_country_code if actor_context else None
    payout_status, payout_excerpt, payout_scope = "UNKNOWN", "", "PAYOUT_CONTEXT_REQUIRED"
    if payout_name:
        hit = re.search(re.escape(payout_name), text, re.I)
        if hit:
            before = text[max(0, hit.start() - 600):hit.start()]
            sentence = text[max(0, hit.start() - 180):hit.end() + 180]
            if _PAYOUT_CONTEXT.search(sentence) and _EXCLUSION.search(sentence):
                payout_status = "EXCLUDED" if primary else "SECONDARY_UNVERIFIED"
                payout_scope = "ACTOR_PAYOUT_COUNTRY"
                payout_excerpt = _excerpt(text, hit.start(), hit.end())
            elif _PAYOUT_CONTEXT.search(sentence) and _COUNTRY_LIST_CONTEXT.search(before):
                payout_status = ok
                payout_scope = "ACTOR_PAYOUT_COUNTRY"
                payout_excerpt = _excerpt(text, hit.start(), hit.end())
        elif _has_list_of_kind(text, "PAYOUT"):
            payout_status = "NOT_LISTED"
            payout_excerpt = "an explicit payout-country list does not name the supplied payout country"
    elif (global_hit := _GLOBAL_PAYOUT_SCOPE.search(text)) and not _EXCLUSION.search(
        text[max(0, global_hit.start() - 100):global_hit.end() + 100]
    ):
        payout_status = ok
        payout_scope = "GLOBAL"
        payout_excerpt = _excerpt(text, global_hit.start(), global_hit.end())
    facts["payout_country_support"] = _fact(
        payout_status, url,
        value={"scope": payout_scope, "country_code": payout_code, "country_name": payout_name},
        excerpt=payout_excerpt,
    )

    methods: list[str] = []
    method_excerpt = ""
    for sentence in re.split(r"[.\n]", text[:40_000]):
        if _PAYOUT_CONTEXT.search(sentence):
            for name in _METHODS:
                if re.search(re.escape(name), sentence, re.I) and name not in methods:
                    methods.append(name)
                    method_excerpt = method_excerpt or " ".join(sentence.split())[:200]
    facts["payout_methods"] = _fact(
        ok if methods else "UNKNOWN", url,
        value={"methods": methods, "provider": actor_context.payout_provider if actor_context else None},
        excerpt=method_excerpt,
    )

    share = re.search(r"(?:contributors?|workers?|freelancers?)\s+(?:always\s+)?(?:get|receive|keep)\s+(\d{1,3})\s?%",
                      text, re.I)
    fee_pct = None
    fee_hit = None
    for hit_ in re.finditer(r"(\d{1,2}(?:\.\d+)?)\s?%[^.\n]{0,60}(?:fee|commission|service charge)|"
                            r"(?:fee|commission)[^.\n]{0,40}?(\d{1,2}(?:\.\d+)?)\s?%", text, re.I):
        fee_pct, fee_hit = hit_.group(1) or hit_.group(2), hit_
        break
    anchor = share or fee_hit
    facts["fees"] = _fact(ok if (share or fee_pct) else "UNKNOWN", url,
                          value={"worker_share_pct": share.group(1) if share else None, "fee_pct": fee_pct},
                          excerpt=_excerpt(text, anchor.start(), anchor.end()) if anchor else "")

    withdrawal = re.search(r"(?:withdrawal|payout|transfer) fee[^.\n]{0,40}?(\$\s?\d+(?:\.\d+)?|\d+(?:\.\d+)?\s?%)",
                           text, re.I)
    wvalue = None
    if withdrawal:
        raw = withdrawal.group(1).replace(" ", "")
        wvalue = {"fixed_usd": raw[1:]} if raw.startswith("$") else {"pct": raw.rstrip("%")}
    facts["withdrawal_fee"] = _fact(ok if withdrawal else "UNKNOWN", url, value=wvalue,
                                    excerpt=_excerpt(text, withdrawal.start(), withdrawal.end()) if withdrawal else "")

    minimum = re.search(
        r"minimum (?:withdrawal|payout|cash ?out|balance)[^$\d]{0,30}"
        r"(\$\s?\d+(?:\.\d+)?|\d+(?:\.\d+)?\s?(?:USD|USDC|USDT|EUR|GBP))",
        text, re.I,
    )
    minimum_value = None
    if minimum:
        raw_minimum = minimum.group(1).strip()
        if raw_minimum.startswith("$"):
            minimum_value = {"amount": raw_minimum[1:].strip(), "currency": "USD"}
        else:
            match_currency = re.search(r"(USD|USDC|USDT|EUR|GBP)$", raw_minimum, re.I)
            if match_currency:
                minimum_value = {
                    "amount": raw_minimum[:match_currency.start()].strip(),
                    "currency": match_currency.group(1).upper(),
                }
    facts["minimum_payout"] = _fact(
        ok if minimum_value else "UNKNOWN", url, value=minimum_value,
        excerpt=_excerpt(text, minimum.start(), minimum.end()) if minimum else "",
    )
    kyc = re.search(r"identity verification|verify your identity|\\bKYC\\b|government[- ]issued ID", text, re.I)
    facts["kyc"] = _fact("REQUIRED_MENTIONED" if kyc else "UNKNOWN", url,
                         excerpt=_excerpt(text, kyc.start(), kyc.end()) if kyc else "")
    return facts

def merge_facts(*fact_sets: Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """Keep the strongest fact per key: EXCLUDED wins, then primary, then secondary, then unknown."""
    rank = {"EXCLUDED": 5, "VERIFIED_PRIMARY": 4, "REQUIRED_MENTIONED": 3, "SECONDARY_UNVERIFIED": 2,
            "NOT_LISTED": 1, "UNKNOWN": 0}
    merged: dict[str, dict[str, Any]] = {}
    for facts in fact_sets:
        for key, fact in facts.items():
            if key not in merged or rank.get(fact["status"], 0) > rank.get(merged[key]["status"], 0):
                merged[key] = dict(fact)
    return merged


# ------------------------------------------------------- GitHub bounty issue checks
_TEST_REPO = re.compile(r"e2e|verify|sandbox|demo|playground|test[-_]|[-_]test\b", re.I)
_LABEL_AMOUNT = re.compile(r"^\$\s?(\d[\d,]*(?:\.\d+)?)$")
_AGENT_BAIT = ("ai only allowed", "ai agent friendly", "agents only", "no humans")
_CLAIM_INTENT = re.compile(
    r"/(?:attempt|claim)\b|pull request that claims|pick (?:this|it) up|working on (?:this|it)|"
    r"i(?:'|\u2019)?(?:ll| will| can| would like to|d like to) (?:work on|take|pick)", re.I)
_REQUIREMENT_HEADING = re.compile(
    r"(?im)^\s{0,3}#{1,6}\s*(?:requirements?|acceptance criteria|expected behavior|"
    r"steps to reproduce|steps to solve|definition of done|what needs to be done)\b"
)
_REQUIREMENT_ACTION = re.compile(
    r"\b(?:implement|add|fix|update|remove|support|ensure|allow|prevent|reproduce|"
    r"should|must|when|then|expected behavior)\b", re.I
)


def _requirements_evidence(text: str) -> str | None:
    normalized = str(text or "").strip()
    if len(normalized) < 60:
        return None
    if _REQUIREMENT_HEADING.search(normalized):
        return " ".join(normalized.split())[:400]
    has_bullets = bool(re.search(r"(?m)^\s*[-*]\s+\S", normalized))
    if has_bullets and len(normalized) >= 100 and _REQUIREMENT_ACTION.search(normalized):
        return " ".join(normalized.split())[:400]
    return None


def _age_days(stamp: str | None, now: datetime) -> int | None:
    if not stamp:
        return None
    try:
        return (now - datetime.fromisoformat(stamp.replace("Z", "+00:00"))).days
    except ValueError:
        return None


def verify_github_bounty_issue(issue: Mapping[str, Any], comments: list[Mapping[str, Any]],
                               repo: Mapping[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
    """Read the original issue: is it open, unclaimed, and does a funder actually state a reward?"""
    now = now or datetime.now(timezone.utc)
    labels = [str(item.get("name", "")) for item in issue.get("labels", []) if isinstance(item, Mapping)]
    lowered = [label.casefold() for label in labels]
    flags: list[str] = []
    if issue.get("state") != "open":
        availability = "CLOSED"
    elif issue.get("assignees"):
        availability = "ASSIGNED"
    elif any("rewarded" in label for label in lowered):
        availability = "ALREADY_REWARDED"
    else:
        availability = "OPEN_UNCLAIMED"

    reward = None
    funder_bot = None
    trusted_funder_texts = []
    owner_login = str((repo.get("owner") or {}).get("login", "")).casefold()
    for comment in comments:
        login = str((comment.get("user") or {}).get("login", ""))
        login_folded = login.casefold()
        body = str(comment.get("body", ""))
        is_algora_bot = login_folded in {"algora-pbc[bot]", "algora[bot]"}
        trusted_funder = is_algora_bot or (bool(owner_login) and login_folded == owner_login)
        if is_algora_bot and funder_bot is None:
            funder_bot = login
        if trusted_funder:
            trusted_funder_texts.append(body)
        if reward is None and trusted_funder:
            found = parse_rewards(body)
            if found:
                reward = {**found[0], "source": "funder_comment", "comment_by": login,
                          "comment_url": comment.get("html_url")}
    label_amounts = [m.group(1).replace(",", "") for m in (_LABEL_AMOUNT.match(label) for label in labels) if m]
    if reward and label_amounts and Decimal(label_amounts[0]) != Decimal(reward["amount"]):
        flags.append("LABEL_AMOUNT_MISMATCH")
    if reward is None:
        flags.append("NO_FUNDER_REWARD_STATEMENT")
    issue_requirements = _requirements_evidence(str(issue.get("body", "")))
    funder_requirements = next(
        (excerpt for body in trusted_funder_texts
         if (excerpt := _requirements_evidence(body)) is not None),
        None,
    )
    requirements = {
        "status": VERIFIED if issue_requirements or funder_requirements else "UNKNOWN",
        "source": "original_issue" if issue_requirements else "trusted_funder_comment" if funder_requirements else None,
        "excerpt": issue_requirements or funder_requirements,
    }
    claim_attempts = sum(1 for comment in comments if _CLAIM_INTENT.search(str(comment.get("body", ""))))
    if availability == "OPEN_UNCLAIMED" and claim_attempts:
        availability = "OPEN_WITH_ATTEMPTS"
        flags.append("COMPETING_ATTEMPTS")
    if any(bait in label for label in lowered for bait in _AGENT_BAIT):
        flags.append("AGENT_TARGETED_BOUNTY_POSSIBLE_TRAP")
    repo_age = _age_days(repo.get("created_at"), now)
    if repo_age is not None and repo_age < 90:
        flags.append("REPO_UNDER_90_DAYS_OLD")
    if repo.get("stargazers_count", 0) == 0:
        flags.append("REPO_HAS_ZERO_STARS")
    if _TEST_REPO.search(str(repo.get("name", ""))):
        flags.append("LOOKS_LIKE_TEST_OR_DEMO_REPO")
    if repo.get("private") is not False:
        flags.append("REPOSITORY_VISIBILITY_NOT_CONFIRMED_PUBLIC")
    if repo.get("archived"):
        flags.append("REPO_ARCHIVED")
    created = _age_days(issue.get("created_at"), now)
    if created is not None and created > 365 and reward:
        flags.append("OLD_BOUNTY_OVER_1_YEAR")
    return {
        "issue_url": issue.get("html_url"), "title": str(issue.get("title", ""))[:140],
        "repo": repo.get("full_name"), "labels": labels[:8], "availability": availability,
        "reward": reward, "requirements": requirements, "label_amounts": label_amounts, "funder_platform": "algora" if funder_bot else None,
        "claim_attempts_seen": claim_attempts, "flags": flags,
        "repo_stars": repo.get("stargazers_count"), "repo_age_days": repo_age,
        "days_since_update": _age_days(issue.get("updated_at"), now),
        "high_risk": any(flag in flags for flag in (
            "AGENT_TARGETED_BOUNTY_POSSIBLE_TRAP", "LOOKS_LIKE_TEST_OR_DEMO_REPO", "REPO_ARCHIVED",
            "REPOSITORY_VISIBILITY_NOT_CONFIRMED_PUBLIC", "LABEL_AMOUNT_MISMATCH")),
    }


def discover_github_bounties(fetch_json: Callable[[str], Any], *, label: str = "\U0001f48e Bounty",
                             limit: int = 8, now: datetime | None = None) -> list[dict[str, Any]]:
    """Search open, unassigned bounty-labelled issues and read each original issue and its repo."""
    query = f'label:"{label}" state:open is:issue is:public no:assignee'
    result = fetch_json("https://api.github.com/search/issues?" + urlencode(
        {"q": query, "sort": "updated", "order": "desc", "per_page": max(1, min(limit, 15))}))
    verified: list[dict[str, Any]] = []
    for item in (result.get("items") or [])[:limit]:
        repo_full = str(item.get("repository_url", "")).split("/repos/")[-1]
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo_full):
            continue
        repo = fetch_json("https://api.github.com/repos/" + repo_full)
        if not isinstance(repo, dict) or repo.get("private") is not False:
            continue
        comments_url = str(item.get("comments_url", ""))
        comments = fetch_json(comments_url + "?per_page=100&sort=updated&direction=desc") if item.get("comments") else []
        verified.append(verify_github_bounty_issue(item, comments if isinstance(comments, list) else [],
                                                   repo, now=now))
    return verified


# ------------------------------------------------------------ economics and verdict
def net_economics(reward: Mapping[str, Any] | None, facts: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Net amount in USD. Complete only when platform fee AND withdrawal cost are primary-source facts."""
    if not reward:
        return {"complete": False, "reason": "no_reward"}
    amount = Decimal(reward["amount"])
    if reward.get("currency") != "USD":
        return {"complete": False, "gross": str(amount), "currency": reward.get("currency"),
                "reason": "non_usd_reward_needs_conversion"}
    minimum_fact = facts.get("minimum_payout") or {}
    minimum = minimum_fact.get("value") or {}
    if minimum_fact.get("status") != "VERIFIED_PRIMARY" or not isinstance(minimum, Mapping):
        return {"complete": False, "gross": str(amount), "currency": "USD",
                "reason": "minimum_payout_unknown"}
    if minimum.get("currency") != "USD":
        return {"complete": False, "gross": str(amount), "currency": "USD",
                "reason": "minimum_payout_currency_not_comparable"}
    try:
        minimum_amount = Decimal(str(minimum.get("amount")))
    except (InvalidOperation, ValueError):
        return {"complete": False, "gross": str(amount), "currency": "USD",
                "reason": "minimum_payout_amount_invalid"}
    if not minimum_amount.is_finite() or minimum_amount <= 0:
        return {"complete": False, "gross": str(amount), "currency": "USD",
                "reason": "minimum_payout_amount_invalid"}
    fees = facts.get("fees") or {}
    values = fees.get("value") or {}
    share, fee_pct = values.get("worker_share_pct"), values.get("fee_pct")
    if fees.get("status") != "VERIFIED_PRIMARY" or (share is None and fee_pct is None):
        return {"complete": False, "gross": str(amount), "currency": "USD", "reason": "platform_fee_unknown"}
    kept = Decimal(share) / 100 if share is not None else Decimal(1) - Decimal(fee_pct) / 100
    net = amount * kept
    if net < minimum_amount:
        return {"complete": False, "gross": str(amount), "currency": "USD",
                "after_platform_fee": str(net.quantize(Decimal("0.01"))),
                "minimum_payout_usd": str(minimum_amount),
                "reason": "reward_below_minimum_payout_after_platform_fee"}
    withdrawal = facts.get("withdrawal_fee") or {}
    if withdrawal.get("status") != "VERIFIED_PRIMARY" or not withdrawal.get("value"):
        return {"complete": False, "gross": str(amount), "currency": "USD",
                "after_platform_fee": str(net.quantize(Decimal("0.01"))),
                "reason": "withdrawal_or_conversion_cost_unknown"}
    cost = withdrawal["value"]
    if "fixed_usd" in cost:
        net -= Decimal(cost["fixed_usd"])
    else:
        net -= net * Decimal(cost["pct"]) / 100
    net = net.quantize(Decimal("0.01"))
    return {"complete": net > 0, "gross": str(amount), "currency": "USD", "net_usd": str(net),
            "reason": "ok" if net > 0 else "net_not_positive"}


def _context_fact_applies(fact: Mapping[str, Any], *, scope: str, country_code: str | None,
                          country_name: str | None) -> bool:
    value = fact.get("value") or {}
    if not isinstance(value, Mapping):
        return False
    if value.get("scope") == "GLOBAL":
        return True
    return (
        value.get("scope") == scope
        and ((country_code and value.get("country_code") == country_code)
             or (country_name and str(value.get("country_name", "")).casefold() == country_name.casefold()))
    )


def _context_fact_matches(fact: Mapping[str, Any], *, scope: str, country_code: str | None,
                           country_name: str | None) -> bool:
    return fact.get("status") == "VERIFIED_PRIMARY" and _context_fact_applies(
        fact, scope=scope, country_code=country_code, country_name=country_name
    )


def assess_opportunity(candidate: Mapping[str, Any], facts: Mapping[str, Mapping[str, Any]], *,
                        actor_context: ActorContext | None = None) -> dict[str, Any]:
    """VERIFIED only when source terms and explicit actor/account context agree."""
    criteria: dict[str, str] = {}
    blockers: list[str] = []
    missing: list[str] = []
    availability = candidate.get("availability")
    criteria["availability"] = VERIFIED if availability == "OPEN_UNCLAIMED" else str(availability or "UNKNOWN")
    if availability in {"CLOSED", "ASSIGNED", "ALREADY_REWARDED"}:
        blockers.append("task_not_available:" + availability)
    elif availability != "OPEN_UNCLAIMED":
        missing.append("availability_uncontested:" + str(availability))
    reward = candidate.get("reward")
    criteria["reward"] = VERIFIED if reward else "UNKNOWN"
    if not reward:
        missing.append("reward_not_stated_by_funder")
    requirements = candidate.get("requirements") or {}
    criteria["requirements"] = VERIFIED if requirements.get("status") == VERIFIED else "UNKNOWN"
    if criteria["requirements"] != VERIFIED:
        missing.append("task_requirements_not_clear_in_original_source")

    applicant = facts.get("applicant_eligibility") or {"status": "UNKNOWN"}
    if (applicant.get("status") == "EXCLUDED" and _context_fact_applies(
        applicant, scope="ACTOR_COUNTRY",
        country_code=actor_context.applicant_country_code if actor_context else None,
        country_name=actor_context.applicant_country_name if actor_context else None,
    )):
        criteria["applicant_eligibility"] = "EXCLUDED"
        blockers.append("applicant_country_excluded_for_this_opportunity")
    elif _context_fact_matches(
        applicant, scope="ACTOR_COUNTRY",
        country_code=actor_context.applicant_country_code if actor_context else None,
        country_name=actor_context.applicant_country_name if actor_context else None,
    ):
        criteria["applicant_eligibility"] = VERIFIED
    else:
        criteria["applicant_eligibility"] = "UNKNOWN"
        missing.append("applicant_eligibility_unverified_for_actor_context")

    payout_country = facts.get("payout_country_support") or {"status": "UNKNOWN"}
    if (payout_country.get("status") == "EXCLUDED" and _context_fact_applies(
        payout_country, scope="ACTOR_PAYOUT_COUNTRY",
        country_code=actor_context.payout_country_code if actor_context else None,
        country_name=actor_context.payout_country_name if actor_context else None,
    )):
        criteria["payout_country_support"] = "EXCLUDED"
        blockers.append("payout_country_not_supported_for_actor")
    elif _context_fact_matches(
        payout_country, scope="ACTOR_PAYOUT_COUNTRY",
        country_code=actor_context.payout_country_code if actor_context else None,
        country_name=actor_context.payout_country_name if actor_context else None,
    ):
        criteria["payout_country_support"] = VERIFIED
    else:
        criteria["payout_country_support"] = "UNKNOWN"
        missing.append("payout_country_support_unverified_for_actor")

    payout = facts.get("payout_methods") or {"status": "UNKNOWN"}
    payout_value = payout.get("value") or {}
    source_methods = set(payout_value.get("methods", [])) if isinstance(payout_value, Mapping) else set()
    actor_methods = set(actor_context.payout_methods) if actor_context else set()
    if actor_context and actor_context.payout_account_available is False:
        criteria["payout_method"] = "UNAVAILABLE"
        blockers.append("actor_payout_account_unavailable")
    elif (payout.get("status") == "VERIFIED_PRIMARY" and actor_context
          and actor_context.payout_account_available is True and source_methods.intersection(actor_methods)):
        criteria["payout_method"] = VERIFIED
    else:
        criteria["payout_method"] = "UNKNOWN"
        missing.append("payout_method_and_actor_account_availability_unverified")

    econ = net_economics(reward, facts)
    criteria["fees_and_net"] = VERIFIED if econ.get("complete") else "UNKNOWN"
    if not econ.get("complete"):
        missing.append("net_economics_incomplete:" + str(econ.get("reason")))
    if candidate.get("high_risk"):
        blockers.append("high_risk_flags:" + ",".join(candidate.get("flags", [])))
    verdict = NOT_MET if blockers else (NOT_VERIFIED if missing else VERIFIED)
    kyc = facts.get("kyc") or {}
    return {"verdict": verdict, "criteria": criteria, "blockers": blockers, "missing": missing,
            "net_economics": econ,
            "actor_context_supplied": actor_context is not None,
            "human_handoff": ["identity_or_kyc_may_be_required"] if kyc.get("status") == "REQUIRED_MENTIONED" else []}

def summarize_mission(assessed: list[dict[str, Any]], page_kinds: Mapping[str, str]) -> dict[str, Any]:
    """Mission verdict: VERIFIED only if some assessed opportunity is VERIFIED; never from plumbing."""
    verdicts = [item["assessment"]["verdict"] for item in assessed]
    verdict = VERIFIED if VERIFIED in verdicts else NOT_VERIFIED if NOT_VERIFIED in verdicts else NOT_MET
    rank = {VERIFIED: 0, NOT_VERIFIED: 1, NOT_MET: 2}
    ordered = sorted(assessed, key=lambda item: (rank[item["assessment"]["verdict"]],
                                                 len(item["assessment"]["missing"]),
                                                 len(item["candidate"].get("flags", []))))
    return {"mission_verdict": verdict, "best_candidate": ordered[0] if ordered else None,
            "candidates_assessed": len(assessed), "platform_page_kinds": dict(page_kinds),
            "open_task_evidence_pages": [url for url, kind in page_kinds.items()
                                         if kind in {"TASK_LISTING", "TASK_DETAIL"}]}
