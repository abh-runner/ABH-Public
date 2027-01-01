"""Deterministic, evidence-bounded commercial offer drafts for verified problem leads.

Drafts are internal only. They do not contact prospects, promise availability,
assert that a lead is funded, or finalize pricing without an owner-approved rate.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any
from urllib.parse import urlsplit

SUPPORTED_DECISION = "PREPARE_SANDBOX"


def _classify(title: str) -> tuple[str, list[str], tuple[int, int]]:
    text = " ".join(title.lower().split())
    if any(word in text for word in ("test", "testing", "regression", "coverage")):
        return (
            "Regression test development",
            ["Review the existing behavior and test conventions", "Add focused regression tests for the stated issue", "Run the relevant test suite and report results"],
            (1, 3),
        )
    if any(word in text for word in ("api", "integration", "endpoint", "webhook")):
        return (
            "API or integration repair",
            ["Reproduce the described integration behavior", "Implement a bounded fix or compatibility adjustment", "Add focused tests and document the verification"],
            (4, 10),
        )
    if any(word in text for word in ("bug", "fix", "error", "crash", "failure")):
        return (
            "Bug fix and regression coverage",
            ["Reproduce the reported defect", "Implement the smallest targeted correction", "Add a regression test and run relevant checks"],
            (2, 6),
        )
    if any(word in text for word in ("doc", "readme", "guide")):
        return (
            "Documentation improvement",
            ["Confirm the current behavior against source", "Update the relevant documentation", "Check links and examples where feasible"],
            (1, 2),
        )
    if any(word in text for word in ("automation", "workflow", "ci", "pipeline")):
        return (
            "Automation or CI improvement",
            ["Inspect the current workflow and failure context", "Prepare a narrowly scoped automation change", "Validate with bounded tests or a dry run"],
            (3, 8),
        )
    return (
        "Technical investigation and implementation",
        ["Confirm the issue's scope and reproduction details", "Propose a minimal implementation plan before coding", "Validate the agreed outcome with targeted checks"],
        (2, 5),
    )


def build_commercial_offer_draft(candidate: dict[str, Any], *,
                                 hourly_rate_minor: int | None = None,
                                 currency: str | None = None) -> dict[str, Any]:
    """Create a cautious offer draft only from a canonical-verification shortlist row."""
    if candidate.get("decision") != SUPPORTED_DECISION:
        raise ValueError("candidate_not_cleared_for_draft")
    title = candidate.get("title")
    url = candidate.get("canonical_url") or candidate.get("url")
    lead_id = candidate.get("lead_id")
    repository = candidate.get("repository")
    if not isinstance(title, str) or not title.strip() or len(title) > 500:
        raise ValueError("invalid_candidate_title")
    if not isinstance(lead_id, str) or not lead_id.strip() or len(lead_id) > 128:
        raise ValueError("invalid_lead_id")
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("invalid_candidate_url")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != "github.com" or parsed.username or parsed.password:
        raise ValueError("candidate_url_not_canonical_github")
    if not isinstance(repository, str) or not repository.strip() or len(repository) > 200:
        raise ValueError("invalid_repository")
    if hourly_rate_minor is not None and (
        isinstance(hourly_rate_minor, bool) or not isinstance(hourly_rate_minor, int)
        or hourly_rate_minor < 0
    ):
        raise ValueError("hourly_rate_minor_must_be_nonnegative_integer")
    if hourly_rate_minor is not None and (not isinstance(currency, str) or len(currency) != 3):
        raise ValueError("currency_required_for_rate")
    if hourly_rate_minor is None and currency is not None:
        raise ValueError("currency_without_rate")

    service, steps, hours = _classify(title)
    price_range = None
    pricing_status = "OWNER_RATE_REQUIRED"
    if hourly_rate_minor is not None:
        price_range = {
            "min_minor": hours[0] * hourly_rate_minor,
            "max_minor": hours[1] * hourly_rate_minor,
            "currency": currency.upper(),
            "basis": "estimated_hours multiplied by owner-configured hourly rate",
        }
        pricing_status = "ESTIMATE_ONLY"

    issue_reference = f"{repository} — {title.strip()}"
    message = (
        f"Hello, I noticed the open issue {issue_reference}. "
        f"I can help with a small, scoped {service.lower()} engagement and provide focused verification. "
        "Before proceeding, is this issue part of a funded/paid scope, and would a short proposal be useful? "
        "I would confirm acceptance criteria, timing, and price with you before starting."
    )
    draft = {
        "lead_id": lead_id,
        "source_url": url,
        "source_title": title.strip(),
        "repository": repository,
        "verification_basis": "canonical_verified_shortlist",
        "service": service,
        "problem_summary": title.strip(),
        "proposed_steps": steps,
        "deliverables": [
            "A scoped change or test artifact tied to the stated issue",
            "Verification results and a concise handoff report",
        ],
        "acceptance_criteria": [
            "The maintainer confirms scope and acceptance criteria before work begins",
            "Relevant tests/checks pass, or failures are clearly documented",
            "The final diff is limited to the agreed scope",
        ],
        "estimated_hours": {"min": hours[0], "max": hours[1], "confidence": "LOW; title-only scope"},
        "pricing": {"status": pricing_status, "range": price_range},
        "assumptions": [
            "The public issue title is the only problem description used by this draft",
            "Issue availability and maintainer interest can change after verification",
            "No paid budget or payment terms have been verified",
            "No source code has been cloned or executed for this draft",
        ],
        "risks": ["This may be volunteer open-source work rather than a commercial request"],
        "outreach_message_draft": message,
        "status": "DRAFT_NEEDS_OWNER_REVIEW",
        "external_action_authorized": False,
    }
    encoded = json.dumps(draft, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {**draft, "content_hash": hashlib.sha256(encoded.encode("utf-8")).hexdigest()}
