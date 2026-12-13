"""Zero-spend, approval-first owned-product marketing primitives.

This module prepares campaign drafts and measures supplied outcomes. It never
publishes, sends messages, creates accounts, spends money, or claims revenue
from unconfirmed conversions.
"""
from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def _validate_http_url(value: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty URL")
    parsed = urlsplit(value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"{field} must use HTTP or HTTPS")
    if parsed.username or parsed.password:
        raise ValueError(f"{field} must not contain credentials")
    return value.strip()


def _slug(value: str) -> str:
    result = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    if not result:
        raise ValueError("campaign identifiers must contain letters or digits")
    return result[:64].strip("-")


def _unit_interval(value: float, field: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a number between 0 and 1")
    if not isfinite(value) or not 0 <= value <= 1:
        raise ValueError(f"{field} must be a finite number between 0 and 1")


@dataclass(frozen=True)
class MarketingOffer:
    offer_id: str
    name: str
    audience: str
    problem: str
    value_proposition: str
    landing_url: str
    call_to_action: str
    proof_points: tuple[str, ...] = ()
    approved_channels: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for field in ("offer_id", "name", "audience", "problem", "value_proposition", "call_to_action"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} is required")
        _validate_http_url(self.landing_url, "landing_url")
        if any(not isinstance(item, str) or not item.strip() for item in self.proof_points):
            raise ValueError("proof_points must contain non-empty strings")
        if any(not isinstance(item, str) or not item.strip() for item in self.approved_channels):
            raise ValueError("approved_channels must contain non-empty channel IDs")


@dataclass(frozen=True)
class MarketingChannel:
    channel_id: str
    name: str
    url: str
    audience_fit: float
    intent_fit: float
    demand_evidence: float
    policy_fit: float
    effort_hours: float
    estimated_cost_usd: float
    rules_reviewed: bool
    promotion_allowed: bool
    evidence_urls: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for field in ("channel_id", "name"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} is required")
        _validate_http_url(self.url, "channel url")
        for field in ("audience_fit", "intent_fit", "demand_evidence", "policy_fit"):
            _unit_interval(getattr(self, field), field)
        for field in ("effort_hours", "estimated_cost_usd"):
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value) or value < 0:
                raise ValueError(f"{field} must be a finite non-negative number")
        if self.effort_hours == 0:
            raise ValueError("effort_hours must be greater than zero")
        if any(not _validate_http_url(url, "evidence URL") for url in self.evidence_urls):
            raise ValueError("invalid evidence URL")


@dataclass(frozen=True)
class ChannelScore:
    channel_id: str
    score: float
    eligible: bool
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class CampaignDraft:
    offer_id: str
    channel_id: str
    campaign_id: str
    tracked_url: str
    headline: str
    body: str
    call_to_action: str
    evidence_urls: tuple[str, ...]
    publish_status: str = "DRAFT_ONLY"


@dataclass(frozen=True)
class CampaignOutcome:
    impressions: int
    clicks: int
    conversions: int
    confirmed_revenue_usd: float = 0.0
    spend_usd: float = 0.0

    def __post_init__(self) -> None:
        for field in ("impressions", "clicks", "conversions"):
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{field} must be a non-negative integer")
        if self.clicks > self.impressions:
            raise ValueError("clicks cannot exceed impressions")
        if self.conversions > self.clicks:
            raise ValueError("conversions cannot exceed clicks")
        for field in ("confirmed_revenue_usd", "spend_usd"):
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value) or value < 0:
                raise ValueError(f"{field} must be a finite non-negative number")
        if self.spend_usd != 0:
            raise ValueError("marketing spend is disabled; spend_usd must remain zero")


def score_channel(channel: MarketingChannel) -> ChannelScore:
    """Score a researched channel; unsafe or paid channels fail closed."""
    reasons: list[str] = []
    if not channel.rules_reviewed:
        reasons.append("COMMUNITY_RULES_NOT_REVIEWED")
    if not channel.promotion_allowed:
        reasons.append("PROMOTION_NOT_ALLOWED")
    if channel.estimated_cost_usd != 0:
        reasons.append("NON_ZERO_OR_UNKNOWN_COST")
    if not channel.evidence_urls:
        reasons.append("MISSING_DEMAND_EVIDENCE")
    # Evidence-backed fit score; effort is a transparent bounded penalty.
    fit = (
        0.30 * channel.audience_fit
        + 0.25 * channel.intent_fit
        + 0.20 * channel.demand_evidence
        + 0.25 * channel.policy_fit
    )
    effort_penalty = min(channel.effort_hours, 20.0) * 0.005
    score = round(max(0.0, min(100.0, (fit - effort_penalty) * 100)), 2)
    return ChannelScore(channel.channel_id, score, not reasons, tuple(reasons))


def build_campaign_draft(
    offer: MarketingOffer,
    channel: MarketingChannel,
    *,
    campaign_name: str,
) -> CampaignDraft:
    """Create a channel-specific draft only; never send or publish it."""
    if channel.channel_id not in offer.approved_channels and "*" not in offer.approved_channels:
        raise PermissionError("CHANNEL_NOT_APPROVED_FOR_OFFER")
    result = score_channel(channel)
    if not result.eligible:
        raise PermissionError("CHANNEL_NOT_ELIGIBLE: " + ",".join(result.reasons))
    campaign_id = _slug(campaign_name)
    parts = urlsplit(offer.landing_url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if not k.startswith("utm_")]
    query.extend([
        ("utm_source", _slug(channel.channel_id)),
        ("utm_medium", "community" if "community" in channel.name.lower() or "forum" in channel.name.lower() else "referral"),
        ("utm_campaign", campaign_id),
    ])
    tracked_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))
    proof = " ".join(offer.proof_points)
    body = (
        f"For {offer.audience}: {offer.problem} "
        f"{offer.value_proposition} "
        + (f"Evidence: {proof} " if proof else "")
        + f"Resource: {tracked_url}"
    )
    return CampaignDraft(
        offer_id=offer.offer_id,
        channel_id=channel.channel_id,
        campaign_id=campaign_id,
        tracked_url=tracked_url,
        headline=offer.name,
        body=body,
        call_to_action=offer.call_to_action,
        evidence_urls=channel.evidence_urls,
    )


def measure_campaign(outcome: CampaignOutcome) -> dict[str, float | int | None]:
    """Return transparent funnel metrics; revenue is confirmed receipts only."""
    ctr = outcome.clicks / outcome.impressions if outcome.impressions else None
    conversion_rate = outcome.conversions / outcome.clicks if outcome.clicks else None
    revenue_per_conversion = (
        outcome.confirmed_revenue_usd / outcome.conversions if outcome.conversions else None
    )
    return {
        "impressions": outcome.impressions,
        "clicks": outcome.clicks,
        "conversions": outcome.conversions,
        "ctr": round(ctr, 6) if ctr is not None else None,
        "conversion_rate": round(conversion_rate, 6) if conversion_rate is not None else None,
        "confirmed_revenue_usd": round(float(outcome.confirmed_revenue_usd), 2),
        "spend_usd": 0,
        "revenue_per_conversion_usd": round(revenue_per_conversion, 2) if revenue_per_conversion is not None else None,
    }
