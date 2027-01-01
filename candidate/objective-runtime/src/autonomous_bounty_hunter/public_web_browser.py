"""Read-only public-web browser adapter and SQLite queue worker.

Uses an isolated browser context over owner-controlled localhost CDP. Supports
DuckDuckGo HTML search and public HTTPS page reading. It never logs in, fills
forms, submits, downloads, or bypasses access challenges.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import socket
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from urllib.parse import urlencode, urlparse, parse_qs

from typing import Any, Mapping

from .job_queue import SQLiteJobQueue
from .evidence_ledger import EvidenceLedger
from .safe_text import sanitize_evidence
from .blocker_recovery import classify_blocker

MAX_QUERY = 500
MAX_PAGE_TEXT = 20_000
MAX_EVIDENCE_EXCERPT = 3_000
MAX_RESULTS = 20
MAX_WAIT_MS = 30_000
SEARCH_HOST = "html.duckduckgo.com"


class PublicBrowserError(ValueError):
    """Sanitized, bounded public-browser error."""


def validate_public_url(url: str) -> str:
    if not isinstance(url, str) or len(url) > 2048:
        raise PublicBrowserError("url_invalid")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise PublicBrowserError("https_public_url_required")
    try:
        port = parsed.port
    except ValueError:
        raise PublicBrowserError("port_invalid") from None
    if port not in (None, 443):
        raise PublicBrowserError("nonstandard_port_blocked")
    host = parsed.hostname.casefold().rstrip(".")
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal", ".test")):
        raise PublicBrowserError("local_hostname_blocked")
    try:
        address = ip_address(host)
    except ValueError:
        address = None
    if address is not None and (address.is_private or address.is_loopback or address.is_link_local or address.is_reserved or address.is_multicast):
        raise PublicBrowserError("private_ip_blocked")
    return url


def _safe_evidence_excerpt(value: str) -> str:
    sanitized = sanitize_evidence(value, limit=MAX_EVIDENCE_EXCERPT)
    return re.sub(r"(?i)\b(?:api[_-]?key|password|passwd|secret|bearer|cookie)\s*[:=]\s*\[REDACTED\]", "[REDACTED]", sanitized)


def _is_access_challenge(title: str, body: str) -> bool:
    """Detect common human-verification pages even when they return HTTP 200."""
    normalized_title = re.sub(r"\s+", " ", str(title or "")).strip().casefold()
    text = (str(title or "") + " " + str(body or "")).casefold()
    explicit_markers = (
        "verify you are human",
        "verify you are a human",
        "unusual traffic detected",
        "robot check",
        "security check to continue",
        "checking your browser before accessing",
        "complete the captcha",
        "captcha verification",
        "cf-chl-",
        "challenge-platform",
    )
    if any(marker in text for marker in explicit_markers):
        return True
    if normalized_title in {"just a moment", "just a moment...", "attention required"}:
        return "cloudflare" in text or "checking your browser" in text
    return False


def _safe_request_url(url: str) -> bool:
    try:
        validate_public_url(url)
        host = urlparse(url).hostname
        if host is None:
            return False
        try:
            address = ip_address(host)
            resolved = [address]
        except ValueError:
            resolved = [ip_address(item[4][0]) for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)]
        if not resolved or any(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast for ip in resolved):
            return False
        return True
    except (PublicBrowserError, OSError, ValueError):
        return False


class PlaywrightCDPPublicBrowser:
    """One-shot public search/read operation in a fresh, isolated browser context."""

    def __init__(self, cdp_endpoint: str | None = None, *, timeout_ms: int = MAX_WAIT_MS):
        if cdp_endpoint is None:
            self.endpoint = None
        else:
            from .playwright_web_session_connector import _local_cdp_endpoint
            self.endpoint = _local_cdp_endpoint(cdp_endpoint)
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not 5_000 <= timeout_ms <= MAX_WAIT_MS:
            raise PublicBrowserError("timeout_out_of_range")
        self.timeout_ms = timeout_ms

    def _run(self, target_url: str, *, search: bool) -> dict[str, Any]:
        target_url = validate_public_url(target_url)
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise PublicBrowserError("playwright_dependency_missing") from None
        playwright = browser = context = None
        trace = []
        failure_step = "browser_launch" if self.endpoint is None else "cdp_connect"
        try:
            playwright = sync_playwright().start()
            if self.endpoint is None:
                browser = playwright.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
                trace.append({"step": "isolated_browser_launched", "status": "COMPLETED"})
            else:
                browser = playwright.chromium.connect_over_cdp(self.endpoint, timeout=5000)
                trace.append({"step": "cdp_connected", "status": "COMPLETED"})
            failure_step = "context_create"
            context = browser.new_context()
            context.route("**/*", lambda route: route.continue_() if _safe_request_url(route.request.url) else route.abort())
            page = context.new_page()
            page.set_default_navigation_timeout(self.timeout_ms)
            trace.append({"step": "isolated_context_created", "status": "COMPLETED"})
            response = page.goto(target_url, wait_until="domcontentloaded", timeout=self.timeout_ms)
            final_url = validate_public_url(page.url)
            if response is None:
                raise PublicBrowserError("navigation_response_missing")
            status_code = response.status
            if status_code >= 400:
                blocked_body = sanitize_evidence(page.locator("body").inner_text(timeout=2000), limit=4000)
                if _is_access_challenge(page.title(), blocked_body):
                    raise PublicBrowserError("access_challenge")
                raise PublicBrowserError(f"http_status_{status_code}")
            trace.append({"step": "public_navigation", "status": "COMPLETED", "http_status": status_code})
            failure_step = "extract"
            title = page.title()[:300]
            body = sanitize_evidence(page.locator("body").inner_text(timeout=5000), limit=MAX_PAGE_TEXT)
            if _is_access_challenge(title, body):
                raise PublicBrowserError("access_challenge")
            links = []
            if search:
                search_host = (urlparse(target_url).hostname or "").casefold()
                if search_host.endswith("bing.com"):
                    raw_links = page.locator("li.b_algo h2 a").evaluate_all("""nodes => nodes
                        .map(a => ({href: a.href, title: (a.innerText || a.textContent || '').trim()}))
                        .filter(x => x.href && x.title).slice(0, 80)""")
                elif search_host.endswith("duckduckgo.com"):
                    raw_links = page.locator("a.result__a").evaluate_all("""nodes => nodes
                        .map(a => ({href: a.href, title: (a.innerText || a.textContent || '').trim()}))
                        .filter(x => x.href && x.title).slice(0, 80)""")
                else:
                    raw_links = page.locator("a").evaluate_all("""nodes => nodes
                        .filter(a => a.offsetWidth > 0 && a.offsetHeight > 0)
                        .map(a => ({href: a.href, title: (a.innerText || a.textContent || '').trim()}))
                        .filter(x => x.href && x.title).slice(0, 80)""")
                seen_urls = set()
                for item in raw_links:
                    href = item.get("href", "")
                    link_host = (urlparse(href).hostname or "").casefold()
                    link_params = parse_qs(urlparse(href).query)
                    if link_host.endswith("duckduckgo.com"):
                        href = link_params.get("uddg", [href])[0]
                    elif link_host.endswith("bing.com"):
                        encoded = link_params.get("u", [""])[0]
                        if encoded.startswith("a1"):
                            try:
                                href = base64.urlsafe_b64decode(encoded[2:] + "=" * (-len(encoded[2:]) % 4)).decode("utf-8")
                            except Exception:
                                continue
                        else:
                            continue
                    elif link_host.endswith("google.com") and urlparse(href).path == "/url":
                        href = link_params.get("q", link_params.get("url", [href]))[0]
                    if not _safe_request_url(href) or href in seen_urls:
                        continue
                    seen_urls.add(href)
                    links.append({"url": href, "title": sanitize_evidence(item.get("title", ""), limit=300)})
                    if len(links) >= MAX_RESULTS:
                        break
                trace.append({"step": "search_results_extracted", "status": "COMPLETED", "result_count": len(links)})
            provider = "Bing" if (urlparse(target_url).hostname or "").casefold().endswith("bing.com") else "DuckDuckGo" if (urlparse(target_url).hostname or "").casefold().endswith("duckduckgo.com") else "Public search"
            return {"url": final_url, "title": title, "http_status": status_code,
                    "text": body, "links": links, "trace": trace, "search": search,
                    "search_provider": provider if search else None}
        except PublicBrowserError:
            raise
        except Exception as exc:
            error_type = type(exc).__name__.casefold()
            message = str(exc).casefold()
            if "timeout" in error_type or "timeout" in message:
                code = "public_browser_timeout"
            elif "err_name_not_resolved" in message or "name_not_resolved" in message:
                code = "public_browser_dns_failed"
            elif "err_cert" in message or "certificate" in message:
                code = "public_browser_tls_failed"
            elif "err_connection" in message or "connection refused" in message:
                code = "public_browser_connection_failed"
            elif failure_step == "cdp_connect":
                code = "public_browser_cdp_connect_failed"
            elif failure_step == "browser_launch":
                code = "public_browser_launch_failed"
            elif failure_step == "context_create":
                code = "public_browser_context_failed"
            elif failure_step == "navigate":
                code = "public_browser_navigation_failed"
            else:
                code = "public_browser_content_extract_failed"
            trace.append({"step": failure_step, "status": "FAILED", "error_code": code})
            raise PublicBrowserError(code) from None
        finally:
            if context is not None:
                try:
                    context.close()
                except Exception:
                    pass
            if browser is not None:
                try:
                    browser.close() if self.endpoint is None else browser.disconnect()
                except Exception:
                    pass
            if playwright is not None:
                try:
                    playwright.stop()
                except Exception:
                    pass

    def search(self, query: str) -> dict[str, Any]:
        if not isinstance(query, str) or not query.strip() or len(query) > MAX_QUERY:
            raise PublicBrowserError("query_invalid")
        providers = [
            ("DuckDuckGo", "https://" + SEARCH_HOST + "/?" + urlencode({"q": query.strip()})),
            ("Bing", "https://www.bing.com/search?" + urlencode({"q": query.strip()})),
        ]
        failures = []
        for provider, url in providers:
            try:
                result = self._run(url, search=True)
                result["search_provider"] = provider
                if failures:
                    result["trace"].insert(0, {"step": "bounded_provider_fallback",
                        "status": "COMPLETED", "prior_failures": failures})
                return result
            except PublicBrowserError as exc:
                code = str(exc)
                if code == "access_challenge":
                    raise
                if code.startswith(("http_status_403", "http_status_429", "public_browser_connection_failed",
                                    "public_browser_dns_failed", "public_browser_timeout")):
                    failures.append({"provider": provider, "failure_code": code})
                    continue
                raise
        raise PublicBrowserError("public_search_providers_unavailable:" +
                                 ",".join(f["failure_code"] for f in failures))

    def read(self, url: str) -> dict[str, Any]:
        return self._run(url, search=False)


def enqueue_public_web_job(queue: SQLiteJobQueue, *, task_id: str, operation: str,
                           query: str | None = None, url: str | None = None,
                           idempotency_key: str | None = None) -> dict[str, Any]:
    if not isinstance(task_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,100}", task_id):
        raise PublicBrowserError("task_id_invalid")
    if operation == "search":
        if not isinstance(query, str) or not query.strip() or len(query) > MAX_QUERY:
            raise PublicBrowserError("query_invalid")
        request = {"task_id": task_id, "operation": "search", "query": query.strip()}
        request_hash = hashlib.sha256(query.strip().encode()).hexdigest()[:20]
    elif operation == "read":
        safe_url = validate_public_url(url or "")
        request = {"task_id": task_id, "operation": "read", "url": safe_url}
        request_hash = hashlib.sha256(safe_url.encode()).hexdigest()[:20]
    else:
        raise PublicBrowserError("operation_not_allowed")
    key = idempotency_key or f"public-web:{task_id}:{operation}:{request_hash}"
    queued = queue.enqueue("objective.public_web", request, idempotency_key=key, max_attempts=2)
    return {"job_id": queued.job.job_id, "status": queued.job.status,
            "created": queued.created, "request_hash": request_hash}


def _ensure_public_tables(queue: SQLiteJobQueue) -> None:
    queue.connection.executescript("""
        CREATE TABLE IF NOT EXISTS public_browser_output (
            job_id TEXT PRIMARY KEY,
            task_id TEXT NOT NULL,
            output_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS public_browser_trace (
            trace_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL UNIQUE,
            task_id TEXT NOT NULL,
            operation TEXT NOT NULL,
            status TEXT NOT NULL,
            blocker_code TEXT,
            request_hash TEXT NOT NULL,
            output_hash TEXT,
            trace_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
    """)


def process_one_public_web_job(queue: SQLiteJobQueue, *, worker_id: str,
                               browser: PlaywrightCDPPublicBrowser,
                               now: datetime | None = None) -> dict[str, Any] | None:
    _ensure_public_tables(queue)
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    queue.connection.execute("DELETE FROM public_browser_output WHERE expires_at<=?", (current.isoformat(),))
    queue.connection.commit()
    job = queue.claim(worker_id, now=now, lease_seconds=120, job_type="objective.public_web")
    if job is None:
        return None
    payload = job.payload
    task_id = str(payload.get("task_id", ""))
    operation = str(payload.get("operation", ""))
    trace_id = "webtrace-" + hashlib.sha256(job.job_id.encode()).hexdigest()[:20]
    request_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    started = current.isoformat()
    trace = [{"step": "queue_claim", "status": "COMPLETED", "at": started}]
    failure_stage = "browser_operation"
    try:
        # Initialize the append-only evidence schema before browser work so even
        # a blocked/failed read leaves a queryable empty evidence ledger.
        ledger = EvidenceLedger(queue.connection)
        queue.connection.commit()
        if operation == "search":
            result = browser.search(payload.get("query", ""))
        elif operation == "read":
            result = browser.read(payload.get("url", ""))
        else:
            raise PublicBrowserError("operation_not_allowed")
        completed = datetime.now(timezone.utc)
        trace.extend(result.get("trace", []))
        safe_result = {"url": result["url"], "title": result["title"],
            "http_status": result["http_status"], "text": sanitize_evidence(result.get("text", ""), limit=MAX_PAGE_TEXT),
            "links": result.get("links", [])[:MAX_RESULTS], "search": result.get("search", False),
            "search_provider": result.get("search_provider")}
        output_json = json.dumps(safe_result, ensure_ascii=False, sort_keys=True)
        failure_stage = "output_persistence"
        output_hash = hashlib.sha256(output_json.encode()).hexdigest()
        queue.connection.execute("INSERT OR REPLACE INTO public_browser_output VALUES(?,?,?,?,?)",
            (job.job_id, task_id, output_json, completed.isoformat(),
             (completed + timedelta(hours=24)).isoformat()))
        queue.connection.execute("INSERT OR REPLACE INTO public_browser_trace VALUES(?,?,?,?,?,?,?,?,?,?)",
            (trace_id, job.job_id, task_id, operation, "COMPLETED", None,
             request_hash, output_hash, json.dumps(trace, sort_keys=True), started))
        failure_stage = "evidence_ledger"
        ledger.add(task_id=task_id, claim=f"Public page read: {safe_result['title']}",
            source_name=((safe_result.get("search_provider") or "Public search") + " public search") if safe_result.get("search") else "Public browser",
            source_uri=safe_result["url"],
            excerpt=_safe_evidence_excerpt(safe_result["text"])[:1000], observed_at=completed,
            confidence=0.6)
        if operation == "search":
            for link in safe_result["links"][:MAX_RESULTS]:
                ledger.add(task_id=task_id, claim=f"Search result: {link['title']}",
                    source_name=(safe_result.get("search_provider") or "Public search") + " public search",
                    source_uri=link["url"],
                    excerpt=link["title"], observed_at=completed, confidence=0.4,
                    )
        # EvidenceLedger is append-only and caller-transaction-owned. Commit its
        # UNVERIFIED records before the queue opens its own completion transaction.
        queue.connection.commit()
        failure_stage = "queue_completion"
        queue.complete(job.job_id, worker_id, job.lease_token, now=now)
        queue.connection.commit()
        return {"job_id": job.job_id, "task_id": task_id, "status": "COMPLETED",
            "trace_id": trace_id, "output_hash": output_hash, "output": safe_result}
    except Exception as exc:
        # Clear any partially inserted evidence/output before recording the failed job.
        queue.connection.rollback()
        code = exc.args[0] if isinstance(exc, PublicBrowserError) else "public_browser_error"
        decision = classify_blocker(code)
        status = queue.fail(job.job_id, worker_id, job.lease_token,
            error_code=re.sub(r"[^a-z0-9_.-]", "_", code.lower())[:80],
            retryable=decision.recoverable and job.attempts < job.max_attempts,
            retry_delay_seconds=60 if decision.recoverable else 0, now=now)
        trace.append({"step": failure_stage, "status": "FAILED", "blocker": decision.code,
            "error_type": type(exc).__name__})
        queue.connection.execute("INSERT OR REPLACE INTO public_browser_trace VALUES(?,?,?,?,?,?,?,?,?,?)",
            (trace_id, job.job_id, task_id, operation, status, decision.code,
             request_hash, None, json.dumps(trace, sort_keys=True), started))
        queue.connection.commit()
        return {"job_id": job.job_id, "task_id": task_id, "status": status,
            "error_code": decision.code, "failure_code": str(code)[:80], "error_type": type(exc).__name__,
            "failure_stage": failure_stage, "recoverable": decision.recoverable,
            "stop_required": decision.stop_required, "trace_id": trace_id}


def get_public_web_output(queue: SQLiteJobQueue, job_id: str) -> dict[str, Any]:
    row = queue.connection.execute("SELECT * FROM public_browser_output WHERE job_id=?", (job_id,)).fetchone()
    if row is None:
        raise KeyError(job_id)
    result = dict(row)
    result["output"] = json.loads(result.pop("output_json"))
    return result


class PlaywrightLocalPublicBrowser(PlaywrightCDPPublicBrowser):
    """Launch a fresh ephemeral headless browser, without attaching to user sessions."""

    def __init__(self, *, timeout_ms: int = MAX_WAIT_MS):
        super().__init__(None, timeout_ms=timeout_ms)
