-- 0016_commercial_offer_drafts.sql
-- Append-only, internal draft proposals derived from verified shortlist candidates.
-- No external contact or payment action is authorized by these rows.
CREATE TABLE IF NOT EXISTS abh_commercial_offer_drafts (
    draft_id TEXT PRIMARY KEY,
    lead_id TEXT NOT NULL,
    source_url TEXT NOT NULL,
    source_title TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    draft_json TEXT NOT NULL CHECK (json_valid(draft_json)),
    status TEXT NOT NULL DEFAULT 'DRAFT_NEEDS_OWNER_REVIEW'
      CHECK (status IN ('DRAFT_NEEDS_OWNER_REVIEW','APPROVED_FOR_CONTACT','ARCHIVED')),
    created_at TEXT NOT NULL,
    UNIQUE(lead_id, content_hash)
);
CREATE INDEX IF NOT EXISTS idx_abh_offer_drafts_lead
ON abh_commercial_offer_drafts(lead_id, created_at DESC);
CREATE TRIGGER IF NOT EXISTS abh_commercial_offer_drafts_no_delete
BEFORE DELETE ON abh_commercial_offer_drafts
BEGIN SELECT RAISE(ABORT, 'commercial offer drafts are retained'); END;
