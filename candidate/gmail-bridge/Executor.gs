/**
 * ABH Gmail draft executor — source-only, fail-closed Apps Script V8 adapter.
 *
 * This file is intentionally not wired to a trigger or deployed project.
 * It requires Protocol.gs to be loaded in the same Apps Script project.
 * CREATE_DRAFT is the only Gmail side effect supported here. SEND is absent.
 */

const ABH_DRAFT_LEDGER_PROPERTY_ = "ABH_GMAIL_DRAFT_EXECUTION_V1";
const ABH_DRAFT_LEDGER_MAX_RECORDS_ = 80;
const ABH_DRAFT_LEDGER_MAX_BYTES_ = 8000;
const ABH_DRAFT_SCAN_MAX_PAGES_ = 10;
const ABH_DRAFT_SCAN_PAGE_SIZE_ = 100;

function abhDraftFail_(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function abhValidateDraftLedger_(ledger, nowMs) {
  if (!ledger || typeof ledger !== "object" || Array.isArray(ledger)) {
    throw abhDraftFail_("DRAFT_LEDGER_CORRUPT");
  }
  const ids = Object.keys(ledger);
  if (ids.length > ABH_DRAFT_LEDGER_MAX_RECORDS_) {
    throw abhDraftFail_("DRAFT_LEDGER_CAPACITY");
  }
  ids.forEach(function(commandId) {
    const record = ledger[commandId];
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(commandId) ||
        !record || typeof record !== "object" || Array.isArray(record) ||
        !["CREATING", "COMPLETED", "INDETERMINATE"].includes(record.state) ||
        typeof record.fingerprint !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(record.fingerprint) ||
        !Number.isSafeInteger(record.updatedAtMs) || record.updatedAtMs < 0 ||
        (record.state === "COMPLETED" &&
          (typeof record.draftId !== "string" || !record.draftId ||
           typeof record.messageId !== "string" || !record.messageId)) ||
        (record.state !== "COMPLETED" && (record.draftId || record.messageId))) {
      throw abhDraftFail_("DRAFT_LEDGER_CORRUPT");
    }
  });
  return ledger;
}

function abhLoadDraftLedger_(properties, nowMs) {
  const raw = properties.getProperty(ABH_DRAFT_LEDGER_PROPERTY_);
  if (!raw) return {};
  if (typeof raw !== "string" || Utilities.newBlob(raw).getBytes().length > ABH_DRAFT_LEDGER_MAX_BYTES_) {
    throw abhDraftFail_("DRAFT_LEDGER_CAPACITY");
  }
  let ledger;
  try { ledger = JSON.parse(raw); } catch (_) { throw abhDraftFail_("DRAFT_LEDGER_CORRUPT"); }
  return abhValidateDraftLedger_(ledger, nowMs);
}

function abhSaveDraftLedger_(properties, ledger) {
  const raw = JSON.stringify(ledger);
  if (Object.keys(ledger).length > ABH_DRAFT_LEDGER_MAX_RECORDS_ ||
      Utilities.newBlob(raw).getBytes().length > ABH_DRAFT_LEDGER_MAX_BYTES_) {
    throw abhDraftFail_("DRAFT_LEDGER_CAPACITY");
  }
  properties.setProperty(ABH_DRAFT_LEDGER_PROPERTY_, raw);
}

function abhValidateCreateDraftPayload_(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
      Object.keys(payload).sort().join(",") !== "body,subject,to") {
    throw abhDraftFail_("DRAFT_PAYLOAD_INVALID");
  }
  if (typeof payload.to !== "string" || payload.to.length > 254 ||
      !/^[A-Za-z0-9.!#$%&'*+=?^`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/.test(payload.to) ||
      typeof payload.subject !== "string" || !payload.subject.trim() ||
      payload.subject.length > 200 || /[\r\n\x00-\x1f\x7f]/.test(payload.subject) ||
      typeof payload.body !== "string" ||
      Utilities.newBlob(payload.body).getBytes().length > 16384 ||
      payload.body.indexOf("\u0000") >= 0) {
    throw abhDraftFail_("DRAFT_PAYLOAD_INVALID");
  }
}

function abhBuildDraftRaw_(commandId, payload, utilities) {
  const subject = "=?UTF-8?B?" +
    utilities.base64Encode(utilities.newBlob(payload.subject).getBytes()) + "?=";
  const bodyBytes = utilities.newBlob(payload.body.replace(/\r\n?/g, "\n").replace(/\n/g, "\r\n")).getBytes();
  const mime = [
    "To: " + payload.to,
    "Subject: " + subject,
    "X-ABH-Command-ID: " + commandId,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=UTF-8",
    "Content-Transfer-Encoding: base64",
    "",
    utilities.base64Encode(bodyBytes)
  ].join("\r\n");
  return utilities.base64EncodeWebSafe(utilities.newBlob(mime).getBytes()).replace(/=+$/g, "");
}

/**
 * Search a bounded number of draft pages for the deterministic private marker.
 * A partial scan is never treated as proof that no draft exists.
 */
function abhFindDraftsByCommandMarker_(gmail, commandId) {
  let pageToken;
  const matches = [];
  for (let page = 0; page < ABH_DRAFT_SCAN_MAX_PAGES_; page++) {
    const options = { maxResults: ABH_DRAFT_SCAN_PAGE_SIZE_ };
    if (pageToken) options.pageToken = pageToken;
    const listed = gmail.Users.Drafts.list("me", options);
    const drafts = listed && Array.isArray(listed.drafts) ? listed.drafts : [];
    for (let i = 0; i < drafts.length; i++) {
      if (!drafts[i] || typeof drafts[i].id !== "string") continue;
      const full = gmail.Users.Drafts.get("me", drafts[i].id, {
        format: "metadata",
        metadataHeaders: ["X-ABH-Command-ID"]
      });
      const headers = full && full.message && full.message.payload &&
        Array.isArray(full.message.payload.headers) ? full.message.payload.headers : [];
      const found = headers.some(function(header) {
        return header && typeof header.name === "string" &&
          header.name.toLowerCase() === "x-abh-command-id" &&
          header.value === commandId;
      });
      if (found) matches.push({
        draftId: drafts[i].id,
        messageId: full.message && full.message.id
      });
      if (matches.length > 1) return { kind: "multiple" };
    }
    pageToken = listed && listed.nextPageToken;
    if (!pageToken) return matches.length === 1
      ? { kind: "found", draft: matches[0] }
      : { kind: "absent" };
  }
  return { kind: "incomplete" };
}

function abhDraftCompletedResult_(record, duplicate) {
  return {
    status: "completed",
    result: {
      draftId: record.draftId,
      messageId: record.messageId,
      duplicate: duplicate === true
    }
  };
}

/**
 * Execute or reconcile one already-verified CREATE_DRAFT lease.
 *
 * The ledger is written as CREATING before the Gmail API call. If the call
 * throws or the process dies before completion is recorded, later leases only
 * search for the marker; they never issue a second drafts.create call.
 */
function abhExecuteCreateDraft_(command, dependencies) {
  const deps = dependencies || {};
  const properties = deps.properties || PropertiesService.getScriptProperties();
  const lock = deps.lock || LockService.getScriptLock();
  const gmail = deps.gmail || Gmail;
  const utilities = deps.utilities || Utilities;
  const now = deps.now || Date.now;
  if (!command || typeof command !== "object" ||
      !/^[A-Za-z0-9_-]{16,128}$/.test(command.commandId || "") ||
      command.action !== "CREATE_DRAFT") {
    throw abhDraftFail_("DRAFT_COMMAND_INVALID");
  }
  abhValidateCreateDraftPayload_(command.payload);
  const fingerprint = abhReplayHash_(abhCanonicalJson_(command.payload));
  if (!lock.tryLock(5000)) throw abhDraftFail_("DRAFT_EXECUTION_LOCK_UNAVAILABLE");
  let ledger;
  let record;
  try {
    const nowMs = now();
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) throw abhDraftFail_("DRAFT_CLOCK_INVALID");
    ledger = abhLoadDraftLedger_(properties, nowMs);
    record = ledger[command.commandId];
    if (record && record.fingerprint !== fingerprint) {
      throw abhDraftFail_("DRAFT_COMMAND_ID_CONFLICT");
    }
    if (record && record.state === "COMPLETED") {
      return abhDraftCompletedResult_(record, true);
    }

    if (record) {
      const reconciliation = abhFindDraftsByCommandMarker_(gmail, command.commandId);
      if (reconciliation.kind === "found") {
        record = {
          state: "COMPLETED",
          fingerprint: fingerprint,
          draftId: reconciliation.draft.draftId,
          messageId: reconciliation.draft.messageId,
          updatedAtMs: nowMs
        };
        ledger[command.commandId] = record;
        abhSaveDraftLedger_(properties, ledger);
        return abhDraftCompletedResult_(record, true);
      }
      record.state = "INDETERMINATE";
      record.updatedAtMs = nowMs;
      ledger[command.commandId] = record;
      abhSaveDraftLedger_(properties, ledger);
      return {
        status: reconciliation.kind === "multiple" ? "permanent_failure" : "retryable_failure",
        result: { code: reconciliation.kind === "multiple"
          ? "DRAFT_MARKER_MULTIPLE_MATCHES"
          : reconciliation.kind === "incomplete"
            ? "DRAFT_RECONCILIATION_INCOMPLETE"
            : "DRAFT_OUTCOME_INDETERMINATE" }
      };
    }

    if (Object.keys(ledger).length >= ABH_DRAFT_LEDGER_MAX_RECORDS_) {
      throw abhDraftFail_("DRAFT_LEDGER_CAPACITY");
    }
    record = {
      state: "CREATING",
      fingerprint: fingerprint,
      updatedAtMs: nowMs
    };
    ledger[command.commandId] = record;
    abhSaveDraftLedger_(properties, ledger);

    try {
      const raw = abhBuildDraftRaw_(command.commandId, command.payload, utilities);
      const created = gmail.Users.Drafts.create({ message: { raw: raw } }, "me");
      if (!created || typeof created.id !== "string" || !created.message ||
          typeof created.message.id !== "string") {
        throw abhDraftFail_("DRAFT_CREATE_RESPONSE_INVALID");
      }
      record = {
        state: "COMPLETED",
        fingerprint: fingerprint,
        draftId: created.id,
        messageId: created.message.id,
        updatedAtMs: now()
      };
      ledger[command.commandId] = record;
      abhSaveDraftLedger_(properties, ledger);
      return abhDraftCompletedResult_(record, false);
    } catch (error) {
      record.state = "INDETERMINATE";
      record.updatedAtMs = now();
      ledger[command.commandId] = record;
      // If this write also fails, the previously persisted CREATING record
      // still forces reconciliation on the next lease.
      try { abhSaveDraftLedger_(properties, ledger); } catch (_) {}
      return {
        status: "retryable_failure",
        result: { code: "DRAFT_CREATE_OUTCOME_INDETERMINATE" }
      };
    }
  } finally {
    lock.releaseLock();
  }
}

/** Narrow dispatcher; unsupported actions fail closed and SEND is not defined. */
function abhExecuteVerifiedQueueCommand_(command, dependencies) {
  if (!command || typeof command !== "object") throw abhDraftFail_("DRAFT_COMMAND_INVALID");
  if (command.action === "CREATE_DRAFT") return abhExecuteCreateDraft_(command, dependencies);
  return {
    status: "permanent_failure",
    result: { code: "QUEUE_ACTION_NOT_IMPLEMENTED" }
  };
}
