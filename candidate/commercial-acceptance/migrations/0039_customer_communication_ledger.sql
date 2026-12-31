-- 0039_customer_communication_ledger.sql
-- Proposed durable decision/outbox ledger. Does not enable transport or sending.
-- A single guarded INSERT reserves both global and recipient daily quota.
-- Triggers append audit events in the same SQLite statement transaction.

CREATE TABLE IF NOT EXISTS abh_customer_communication_outbox (
    idempotency_key TEXT PRIMARY KEY CHECK (length(idempotency_key) BETWEEN 1 AND 200 AND idempotency_key NOT GLOB '*[^A-Za-z0-9._:-]*'),
    recipient_key_hash TEXT NOT NULL CHECK (length(recipient_key_hash) = 64),
    message_sha256 TEXT NOT NULL CHECK (length(message_sha256) = 64),
    policy_version TEXT NOT NULL CHECK (length(policy_version) BETWEEN 1 AND 80),
    action TEXT NOT NULL CHECK (action IN ('reply_to_inbound','approved_proposal','proposal_follow_up','invoice_reminder','invalid')),
    utc_day TEXT NOT NULL CHECK (length(utc_day) = 10),
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW','DENY','ESCALATE')),
    reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 80 AND reason NOT GLOB '*[^a-z0-9_.:-]*'),
    state TEXT NOT NULL CHECK (state IN (
        'RESERVED','SENDING','SENT','FAILED','UNCERTAIN','ESCALATED','DENIED'
    )),
    last_transition_reason TEXT NOT NULL CHECK (length(last_transition_reason) BETWEEN 1 AND 80 AND last_transition_reason NOT GLOB '*[^a-z0-9_.:-]*'),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (
        (decision = 'ALLOW' AND state IN ('RESERVED','SENDING','SENT','FAILED','UNCERTAIN','ESCALATED'))
        OR (decision = 'DENY' AND state = 'DENIED')
        OR (decision = 'ESCALATE' AND state = 'ESCALATED')
    )
);

CREATE INDEX IF NOT EXISTS idx_abh_customer_comm_quota
ON abh_customer_communication_outbox(utc_day, recipient_key_hash, state);

CREATE INDEX IF NOT EXISTS idx_abh_customer_comm_state
ON abh_customer_communication_outbox(state, updated_at);

CREATE TABLE IF NOT EXISTS abh_customer_communication_events (
    event_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'DECISION','RESERVED','SENDING','SENT','FAILED','UNCERTAIN','ESCALATED','DENIED'
    )),
    from_state TEXT,
    to_state TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW','DENY','ESCALATE')),
    reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 80 AND reason NOT GLOB '*[^a-z0-9_.:-]*'),
    policy_version TEXT NOT NULL,
    message_sha256 TEXT NOT NULL,
    recipient_key_hash TEXT NOT NULL,
    utc_day TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(idempotency_key)
      REFERENCES abh_customer_communication_outbox(idempotency_key) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_abh_customer_comm_events_key
ON abh_customer_communication_events(idempotency_key, created_at);

CREATE TRIGGER IF NOT EXISTS abh_customer_comm_outbox_identity_immutable
BEFORE UPDATE OF idempotency_key, recipient_key_hash, message_sha256, policy_version,
                 action, utc_day, decision, reason, created_at
ON abh_customer_communication_outbox
BEGIN
    SELECT RAISE(ABORT, 'communication reservation identity is immutable');
END;

CREATE TRIGGER IF NOT EXISTS abh_customer_comm_outbox_valid_transition
BEFORE UPDATE OF state ON abh_customer_communication_outbox
WHEN NOT (
    (OLD.state = 'RESERVED' AND NEW.state IN ('SENDING','ESCALATED'))
    OR (OLD.state = 'SENDING' AND NEW.state IN ('SENT','FAILED','UNCERTAIN'))
)
BEGIN
    SELECT RAISE(ABORT, 'invalid communication state transition');
END;

CREATE TRIGGER IF NOT EXISTS abh_customer_comm_outbox_transition_reason_required
BEFORE UPDATE OF state ON abh_customer_communication_outbox
WHEN OLD.state <> NEW.state AND OLD.last_transition_reason = NEW.last_transition_reason
BEGIN
    SELECT RAISE(ABORT, 'communication transition reason is required');
END;

CREATE TRIGGER IF NOT EXISTS abh_customer_comm_outbox_no_metadata_only_update
BEFORE UPDATE OF last_transition_reason, updated_at ON abh_customer_communication_outbox
WHEN OLD.state = NEW.state
BEGIN
    SELECT RAISE(ABORT, 'communication metadata changes require a state transition');
END;

CREATE TRIGGER IF NOT EXISTS abh_customer_comm_outbox_no_delete
BEFORE DELETE ON abh_customer_communication_outbox
BEGIN
    SELECT RAISE(ABORT, 'communication reservations are retained');
END;

CREATE TRIGGER IF NOT EXISTS abh_customer_comm_outbox_insert_event
AFTER INSERT ON abh_customer_communication_outbox
BEGIN
    INSERT INTO abh_customer_communication_events (
        event_id, idempotency_key, event_type, from_state, to_state, decision,
        reason, policy_version, message_sha256, recipient_key_hash, utc_day, created_at
    ) VALUES (
        NEW.idempotency_key || ':created', NEW.idempotency_key,
        CASE WHEN NEW.state IN ('DENIED','ESCALATED') THEN 'DECISION' ELSE 'RESERVED' END,
        NULL, NEW.state, NEW.decision, NEW.reason, NEW.policy_version,
        NEW.message_sha256, NEW.recipient_key_hash, NEW.utc_day, NEW.created_at
    );
END;

CREATE TRIGGER IF NOT EXISTS abh_customer_comm_outbox_update_event
AFTER UPDATE OF state ON abh_customer_communication_outbox
WHEN OLD.state <> NEW.state
BEGIN
    INSERT INTO abh_customer_communication_events (
        event_id, idempotency_key, event_type, from_state, to_state, decision,
        reason, policy_version, message_sha256, recipient_key_hash, utc_day, created_at
    ) VALUES (
        NEW.idempotency_key || ':' || NEW.state, NEW.idempotency_key,
        NEW.state, OLD.state, NEW.state, NEW.decision, NEW.last_transition_reason,
        NEW.policy_version, NEW.message_sha256, NEW.recipient_key_hash,
        NEW.utc_day, NEW.updated_at
    );
END;

CREATE TRIGGER IF NOT EXISTS abh_customer_comm_events_no_update
BEFORE UPDATE ON abh_customer_communication_events
BEGIN
    SELECT RAISE(ABORT, 'communication events are append-only');
END;

CREATE TRIGGER IF NOT EXISTS abh_customer_comm_events_no_delete
BEFORE DELETE ON abh_customer_communication_events
BEGIN
    SELECT RAISE(ABORT, 'communication events are retained');
END;
