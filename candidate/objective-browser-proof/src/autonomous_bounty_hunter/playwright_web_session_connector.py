"""Real browser-session connector using an owner-controlled local Playwright CDP session.

Optional dependency: playwright. This attaches to a locally exposed browser only;
it does not log in, create profiles, evade challenges, or use provider APIs.
The user must separately verify that their provider permits this interaction.
"""
from __future__ import annotations

import re
from typing import Any

PROVIDER_HOSTS = {
    "chatgpt_web": ("chatgpt.com", "chat.openai.com"),
    "claude_web": ("claude.ai",),
    "gemini_web": ("gemini.google.com",),
}
MAX_PROMPT = 8_000
MAX_WAIT_MS = 90_000


class BrowserSessionError(RuntimeError):
    """Sanitized failure to interact with a supported consumer UI."""


def _local_cdp_endpoint(endpoint: str) -> str:
    # CDP is powerful; don't permit a remotely hosted browser endpoint.
    if not isinstance(endpoint, str) or not re.fullmatch(
        r"http://(?:127\.0\.0\.1|localhost)(?::[0-9]{1,5})/?", endpoint
    ):
        raise BrowserSessionError("cdp_endpoint_must_be_localhost")
    port_match = re.search(r":([0-9]{1,5})/?$", endpoint)
    if not port_match or not 1 <= int(port_match.group(1)) <= 65535:
        raise BrowserSessionError("cdp_port_invalid")
    return endpoint.rstrip("/")


def _host_allowed(provider: str, url: str) -> bool:
    from urllib.parse import urlparse

    parsed = urlparse(url)
    return parsed.scheme == "https" and parsed.hostname in PROVIDER_HOSTS.get(provider, ())


def _selectors(provider: str) -> tuple[list[str], list[str], list[str]]:
    if provider == "chatgpt_web":
        return (
            ["#prompt-textarea", '[contenteditable="true"][data-testid="composer"]',
             '[contenteditable="true"]'],
            ['button[data-testid="send-button"]', 'button[aria-label*="Send"]'],
            ['[data-message-author-role="assistant"]'],
        )
    if provider == "claude_web":
        return (
            ['div[contenteditable="true"]', 'textarea'],
            ['button[aria-label*="Send"]', 'button[type="submit"]'],
            ['[data-testid="chat-message"]', '.font-claude-message'],
        )
    if provider == "gemini_web":
        return (
            ['rich-textarea [contenteditable="true"]', 'textarea',
             '[contenteditable="true"]'],
            ['button[aria-label*="Send"]', 'button[aria-label*="Submit"]'],
            ['.model-response', 'message-content'],
        )
    raise BrowserSessionError("provider_not_supported")


def _first_visible(page: Any, selectors: list[str]) -> Any:
    for selector in selectors:
        locator = page.locator(selector).last
        try:
            if locator.is_visible(timeout=750):
                return locator
        except Exception:
            continue
    return None


def _detect_interruption(page: Any) -> None:
    # Only inspect visible rendered text; no hidden app state/API endpoints.
    try:
        body = page.locator("body").inner_text(timeout=1500).lower()[:12000]
    except Exception:
        raise BrowserSessionError("ui_text_unavailable") from None
    markers = {
        "captcha": ("captcha", "verify you are human", "robot check"),
        "login": ("sign in", "log in", "login to continue"),
        "mfa": ("two-factor", "verification code", "authenticator"),
        "quota": ("limit reached", "usage limit", "you've reached your limit"),
        "rate_limit": ("too many requests", "rate limit"),
    }
    for code, phrases in markers.items():
        if any(phrase in body for phrase in phrases):
            raise BrowserSessionError("ui_interruption_" + code)


class PlaywrightCDPWebSession:
    """Callable connector for the adapter: (role, prompt) -> {text, completed}.

    Attach to an already signed-in browser via a localhost CDP endpoint. It
    requires a visible tab at the target provider, checks the URL before use,
    never submits credentials, and returns only the newest visible assistant
    response. This is fragile UI automation and may be disallowed by provider
    terms; keep disabled unless owner has verified permission.
    """

    def __init__(self, *, provider: str, cdp_endpoint: str,
                 timeout_ms: int = MAX_WAIT_MS):
        if provider not in PROVIDER_HOSTS:
            raise BrowserSessionError("provider_not_allowlisted")
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not 5_000 <= timeout_ms <= MAX_WAIT_MS:
            raise BrowserSessionError("timeout_out_of_range")
        self.provider = provider
        self.endpoint = _local_cdp_endpoint(cdp_endpoint)
        self.timeout_ms = timeout_ms

    def __call__(self, role: str, prompt: str) -> dict[str, Any]:
        if role not in {"planner", "researcher", "builder", "reviewer", "qa"}:
            raise BrowserSessionError("role_not_allowlisted")
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > MAX_PROMPT:
            raise BrowserSessionError("prompt_invalid")
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise BrowserSessionError("playwright_optional_dependency_missing") from None

        playwright = None
        browser = None
        try:
            playwright = sync_playwright().start()
            browser = playwright.chromium.connect_over_cdp(self.endpoint, timeout=5_000)
            pages = [page for context in browser.contexts for page in context.pages]
            page = next((p for p in reversed(pages) if _host_allowed(self.provider, p.url)), None)
            if page is None:
                raise BrowserSessionError("no_existing_provider_tab")
            _detect_interruption(page)
            inputs, send_buttons, response_selectors = _selectors(self.provider)
            composer = _first_visible(page, inputs)
            if composer is None:
                raise BrowserSessionError("composer_not_found")
            before = 0
            response_locator = None
            response_selector = response_selectors[0]
            for selector in response_selectors:
                locator = page.locator(selector)
                try:
                    count = locator.count()
                    if count > 0:
                        before = count
                        response_locator = locator
                        response_selector = selector
                        break
                except Exception:
                    continue
            if response_locator is None:
                response_locator = page.locator(response_selector)
            composer.fill(prompt, timeout=5_000)
            send = _first_visible(page, send_buttons)
            if send is not None:
                send.click(timeout=5_000)
            else:
                composer.press("Enter", timeout=5_000)
            _detect_interruption(page)
            # Wait until a new assistant response appears and is no longer changing.
            if response_locator is None:
                raise BrowserSessionError("response_selector_unavailable")
            page.wait_for_function(
                """({selector, before}) => {
                    const nodes = document.querySelectorAll(selector);
                    return nodes.length > before && nodes[nodes.length - 1].innerText.trim().length > 0;
                }""",
                arg={"selector": response_selector, "before": before},
                timeout=self.timeout_ms,
            )
            # UI providers stream. Wait for the newest visible answer to stabilize
            # before returning it (short, bounded quiet window; not a token API).
            page.wait_for_function(
                """({selector}) => {
                    const nodes = document.querySelectorAll(selector);
                    const node = nodes[nodes.length - 1];
                    if (!node || !node.innerText.trim()) return false;
                    const text = node.innerText;
                    const now = Date.now();
                    const state = window.__abhUiStable || (window.__abhUiStable = {});
                    if (state.text !== text) { state.text = text; state.changed = now; }
                    return now - state.changed >= 1800;
                }""",
                arg={"selector": response_selector}, timeout=15_000,
            )
            _detect_interruption(page)
            newest = response_locator.last
            text = newest.inner_text(timeout=5_000).strip()
            if not text:
                raise BrowserSessionError("empty_provider_response")
            return {"text": text[:20_000], "completed": True}
        except BrowserSessionError:
            raise
        except Exception:
            # Never expose Playwright exception details (URLs, prompt, profile info).
            raise BrowserSessionError("browser_ui_interaction_failed") from None
        finally:
            if browser is not None:
                try:
                    browser.disconnect()
                except Exception:
                    pass
            if playwright is not None:
                try:
                    playwright.stop()
                except Exception:
                    pass
