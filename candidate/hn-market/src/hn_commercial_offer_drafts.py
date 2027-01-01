"""Qualify concrete Hacker News problem posts for internal commercial draft preparation.

This uses bounded public story text and deterministic signals only; it never
contacts authors, extracts private data, or treats a post as a funded request.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from typing import Any
from urllib.parse import urlsplit

MAX_STORY_TEXT = 4000
MIN_STORY_CHARS = 60
MIN_QUALIFICATION_SCORE = 4


def clean_story_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = html.unescape(re.sub(r"<[^>]*>", " ", value))
    return " ".join(text.split())[:MAX_STORY_TEXT]


def qualify_hn_problem(*, title: str, story_text: str, signal_type: str,
                       points: int = 0, comments_count: int = 0) -> dict[str, Any]:
    """Score specific technical pain only when the author shows explicit buyer intent."""
    normalized_title = " ".join((title or "").lower().split())
    text = clean_story_text(story_text)
    normalized = text.lower()
    score = 0
    reasons: list[str] = []
    if len(text) >= 200:
        score += 2
        reasons.append("problem_context_present")
    elif len(text) >= MIN_STORY_CHARS:
        score += 1
        reasons.append("some_context_present")
    action_patterns = (
        r"\blooking for\b.{0,60}\b(tool|script|app|software|service|solution|automation)\b",
        r"\bneed\b.{0,60}\b(tool|script|app|software|service|solution|automation|integration)\b",
        r"\bneed a way to\b.{0,30}\b(automate|build|integrate|develop|fix)\b",
        r"\bneed help\b.{0,40}\b(building|automating|integrating|fixing)\b",
        r"\bwant to (build|automate|integrate|develop|fix|replace)\b",
        r"\btrying to (build|automate|integrate|fix|replace)\b",
        r"\bhelp\b.{0,40}\b(build|automate|integrate|fix|develop)\b",
        r"\bmanual(ly)?\b.{0,80}\b(process|task|workflow|reconciliation|reporting|takes|hours|time)\b",
        r"\b(can't|cannot|unable to) (automate|integrate|build|run|process|export|import|connect)\b",
        r"\b(would pay|paid solution|seeking a (tool|developer|solution))\b",
        r"\b(our team needs|my team needs|our company needs)\b",
        r"\brequest for (a |an )?(tool|script|app|software|automation|integration)\b",
    )
    if any(re.search(pattern, normalized) or re.search(pattern, normalized_title) for pattern in action_patterns):
        score += 2
        reasons.append("concrete_action_signal")
    business_terms = ("customer", "business", "company", "client", "team", "startup", "budget", "paid", "users", "revenue", "saaS", "developer", "contractor", "consultant", "agency", "freelancer", "vendor", "hire", "hiring")
    if any(term in normalized or term in normalized_title for term in business_terms):
        score += 1
        reasons.append("commercial_context_signal")
    buyer_intent_patterns = (
        r"\b(?:our|my)\b.{0,40}\b(?:startup|company|business|team|client|customer|department|organization)\b.{0,50}\b(?:needs?|is looking for|wants?|is seeking|struggles? with|has a problem)\b",
        r"\b(?:we|i)\s+(?:are|am)\s+looking for\b.{0,80}\b(?:developer|contractor|consultant|agency|freelancer|vendor|tool|software|automation|integration|service|solution)\b",
        r"\b(?:looking to hire|hiring|seeking)\b.{0,60}\b(?:developer|contractor|consultant|agency|freelancer|vendor)\b",
        r"\b(?:would pay|willing to pay|paid project|paid work|budget(?: of|:)?\s*[$£€]?\d)\b",
        r"\b(?:we|i)\s+(?:need|want)\s+(?:a|an)\s+(?:developer|contractor|consultant|agency|freelancer|vendor|tool|software|automation|integration|service)\b",
    )
    if any(re.search(pattern, normalized) or re.search(pattern, normalized_title) for pattern in buyer_intent_patterns):
        score += 2
        reasons.append("buyer_intent_signal")
    technical_terms = (
        "python", "api", "automation", "automate", "workflow", "integration",
        "integrate", "database", "script", "software", "tool", "backend",
        "developer", "app", "web", "bug", "test", "data", "csv", "agent",
    )
    if any(term in normalized or term in normalized_title for term in technical_terms):
        score += 2
        reasons.append("technical_solution_fit")
    if signal_type == "ASK_HN":
        score += 1
        reasons.append("ask_hn_source")
    if isinstance(points, int) and not isinstance(points, bool) and points >= 10:
        score += 1
        reasons.append("community_attention")
    if isinstance(comments_count, int) and not isinstance(comments_count, bool) and comments_count >= 5:
        score += 1
        reasons.append("discussion_signal")

    qualified = (
        signal_type == "ASK_HN"
        and len(text) >= MIN_STORY_CHARS
        and "concrete_action_signal" in reasons
        and "technical_solution_fit" in reasons
        and "commercial_context_signal" in reasons
        and "buyer_intent_signal" in reasons
        and score >= MIN_QUALIFICATION_SCORE
    )
    return {
        "qualified": qualified,
        "score": min(10, score),
        "reasons": reasons,
        "story_chars": len(text),
        "story_text": text,
    }


def _service_for(text: str) -> tuple[str, list[str], tuple[int, int]]:
    value = text.lower()
    if any(term in value for term in ("api", "integration", "webhook")):
        return "Python API or integration prototype", [
            "Map the required inputs and outputs",
            "Build a small integration or adapter with explicit error handling",
            "Add a testable demo and document setup",
        ], (3, 8)
    if any(term in value for term in ("automation", "automate", "manual", "workflow", "spreadsheet")):
        return "Python workflow automation", [
            "Confirm the repetitive steps and source data",
            "Prototype a small automation with safe validation",
            "Provide a run guide and a sample verification",
        ], (2, 6)
    if any(term in value for term in ("data", "csv", "database", "report")):
        return "Python data-processing tool", [
            "Confirm the data shape and desired result",
            "Build a bounded parser or processing script",
            "Add validation and a reproducible sample",
        ], (2, 6)
    if any(term in value for term in ("bug", "broken", "fail", "crash", "error")):
        return "Python bug investigation and repair", [
            "Clarify the reproduction and expected behavior",
            "Prepare a targeted correction",
            "Add a regression check and report test results",
        ], (2, 6)
    return "Python technical prototype", [
        "Clarify the outcome and smallest useful scope",
        "Prepare a focused proof of concept",
        "Document limitations and a validation path",
    ], (2, 5)


def build_hn_commercial_offer_draft(signal: dict[str, Any]) -> dict[str, Any]:
    """Return a cautious internal draft only for qualified ASK HN problem posts."""
    title = signal.get("title")
    text = clean_story_text(signal.get("story_text"))
    author = signal.get("author")
    hn_id = signal.get("hn_id")
    signal_type = signal.get("signal_type")
    url = signal.get("canonical_url")
    if not isinstance(title, str) or not title.strip() or len(title) > 500:
        raise ValueError("invalid_hn_title")
    if not isinstance(author, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", author):
        raise ValueError("invalid_hn_author")
    if not isinstance(hn_id, str) or not hn_id.isdigit():
        raise ValueError("invalid_hn_id")
    if signal_type != "ASK_HN":
        raise ValueError("not_ask_hn_problem_signal")
    expected_url = f"https://news.ycombinator.com/item?id={hn_id}"
    if url != expected_url:
        raise ValueError("invalid_hn_canonical_url")
    assessment = qualify_hn_problem(
        title=title, story_text=text, signal_type=signal_type,
        points=signal.get("points", 0), comments_count=signal.get("comments_count", 0),
    )
    if not assessment["qualified"]:
        raise ValueError("hn_signal_not_qualified")
    service, steps, hours = _service_for(f"{title} {text}")
    story_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
    summary = text[:600]
    author_url = f"https://news.ycombinator.com/user?id={author}"
    draft = {
        "lead_id": f"hn-story:{hn_id}",
        "source_url": expected_url,
        "source_title": title.strip(),
        "source": "hackernews",
        "author": author,
        "author_profile_url": author_url,
        "verification_basis": "public_ask_hn_story_text_qualification",
        "qualification": {"score": assessment["score"], "reasons": assessment["reasons"],
                          "story_sha256": story_hash, "story_chars": assessment["story_chars"]},
        "problem_summary": summary,
        "service": service,
        "proposed_steps": steps,
        "deliverables": ["A small scoped prototype or technical plan", "Validation notes and a handoff guide"],
        "acceptance_criteria": [
            "Author confirms the problem and scope",
            "Success criteria are agreed before implementation",
            "No work begins until payment and terms are clarified",
        ],
        "estimated_hours": {"min": hours[0], "max": hours[1], "confidence": "LOW; public post context only"},
        "pricing": {"status": "OWNER_RATE_REQUIRED", "range": None},
        "assumptions": [
            "The post is public context, not a confirmed request for paid work",
            "The author may not represent a business or be seeking a vendor",
            "The problem summary is based on public story text and may need clarification",
        ],
        "risks": ["Funding, customer authority, and willingness to hire are unverified"],
        "outreach_message_draft": (
            f"Hi {author} — I read your Ask HN post “{title.strip()}”. "
            f"From the context, a small {service.lower()} may be worth exploring. "
            "If helpful, I can outline a short scope first. Are you looking for a paid solution, "
            "and would you be open to discussing a small, clearly scoped engagement?"
        ),
        "status": "DRAFT_NEEDS_OWNER_REVIEW",
        "external_action_authorized": False,
    }
    encoded = json.dumps(draft, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    draft["content_hash"] = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    return draft
