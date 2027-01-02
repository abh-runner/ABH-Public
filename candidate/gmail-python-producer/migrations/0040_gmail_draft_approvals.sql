-- 0040_gmail_draft_approvals.sql
-- Append-only, per-draft owner approval for Gmail CREATE_DRAFT enqueue.
-- The owner signs one exact commercial draft, recipient and subject offline.
-- This migration is source-only until separately reviewed/applied. It never authorizes SEND.

CREATE TABLE IF NOT EXISTS abh_gmail_draft_approvals (
    approval_id TEXT PRIMARY KEY
      CHECK(length(approval_id)=32 AND approval_id NOT GLOB '*[^0-9a-f]*'),
    draft_id TEXT NOT NULL,
    source_content_hash TEXT NOT NULL
      CHECK(length(source_content_hash)=64 AND source_content_hash NOT GLOB '*[^0-9a-f]*'),
    approval_json TEXT NOT NULL CHECK(json_valid(approval_json)),
    signature TEXT NOT NULL
      CHECK(length(signature)=64 AND signature NOT GLOB '*[^0-9a-f]*'),
    approved_by TEXT NOT NULL CHECK(length(approved_by)>0),
    approved_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(draft_id) REFERENCES abh_commercial_offer_drafts(draft_id)
);

CREATE INDEX IF NOT EXISTS idx_gmail_draft_approvals_draft
ON abh_gmail_draft_approvals(draft_id, created_at DESC);

CREATE TRIGGER IF NOT EXISTS abh_gmail_draft_approvals_source_guard
BEFORE INSERT ON abh_gmail_draft_approvals
WHEN NOT EXISTS (
    SELECT 1 FROM abh_commercial_offer_drafts
    WHERE draft_id=NEW.draft_id
      AND content_hash=NEW.source_content_hash
      AND status IN ('DRAFT_NEEDS_OWNER_REVIEW','APPROVED_FOR_CONTACT')
)
BEGIN
    SELECT RAISE(ABORT,'gmail_draft_approval_source_mismatch');
END;

CREATE TRIGGER IF NOT EXISTS abh_gmail_draft_approvals_mark_owner_approved
AFTER INSERT ON abh_gmail_draft_approvals
BEGIN
    UPDATE abh_commercial_offer_drafts
    SET status='APPROVED_FOR_CONTACT'
    WHERE draft_id=NEW.draft_id
      AND content_hash=NEW.source_content_hash
      AND status='DRAFT_NEEDS_OWNER_REVIEW';
END;

CREATE TRIGGER IF NOT EXISTS abh_gmail_draft_approvals_no_update
BEFORE UPDATE ON abh_gmail_draft_approvals
BEGIN SELECT RAISE(ABORT,'gmail_draft_approvals_append_only'); END;

CREATE TRIGGER IF NOT EXISTS abh_gmail_draft_approvals_no_delete
BEFORE DELETE ON abh_gmail_draft_approvals
BEGIN SELECT RAISE(ABORT,'gmail_draft_approvals_append_only'); END;

CREATE TABLE IF NOT EXISTS abh_gmail_draft_approval_revocations (
    revocation_id TEXT PRIMARY KEY
      CHECK(length(revocation_id)=32 AND revocation_id NOT GLOB '*[^0-9a-f]*'),
    approval_id TEXT NOT NULL UNIQUE,
    revoked_by TEXT NOT NULL CHECK(length(revoked_by)>0),
    reason TEXT NOT NULL CHECK(length(reason)>0),
    created_at TEXT NOT NULL,
    FOREIGN KEY(approval_id) REFERENCES abh_gmail_draft_approvals(approval_id)
);

CREATE TRIGGER IF NOT EXISTS abh_gmail_draft_approval_revocations_no_update
BEFORE UPDATE ON abh_gmail_draft_approval_revocations
BEGIN SELECT RAISE(ABORT,'gmail_draft_approval_revocations_append_only'); END;

CREATE TRIGGER IF NOT EXISTS abh_gmail_draft_approval_revocations_no_delete
BEFORE DELETE ON abh_gmail_draft_approval_revocations
BEGIN SELECT RAISE(ABORT,'gmail_draft_approval_revocations_append_only'); END;

CREATE TRIGGER IF NOT EXISTS abh_gmail_draft_approvals_single_active
BEFORE INSERT ON abh_gmail_draft_approvals
WHEN EXISTS (
    SELECT 1 FROM abh_gmail_draft_approvals existing
    WHERE existing.draft_id=NEW.draft_id
      AND existing.expires_at > NEW.created_at
      AND NOT EXISTS (
          SELECT 1 FROM abh_gmail_draft_approval_revocations revoked
          WHERE revoked.approval_id=existing.approval_id
      )
)
BEGIN
    SELECT RAISE(ABORT,'gmail_draft_approval_already_active');
END;
