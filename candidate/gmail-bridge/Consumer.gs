/**
 * ABH private Gmail bridge poll/verify/execute/ACK consumer.
 *
 * Source-only Apps Script V8 adapter. No trigger is installed. The configured
 * entry point requires owner-supplied ScriptProperties and an HTTPS origin pin.
 * Protocol.gs and Executor.gs must be loaded in the same Apps Script project.
 */

function abhBridgeConsumerFail_(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function abhBridgeOrigin_(value) {
  if (typeof value !== "string" || !value) throw abhBridgeConsumerFail_("BRIDGE_ORIGIN_INVALID");
  let parsed;
  try { parsed = new URL(value); } catch (_) { throw abhBridgeConsumerFail_("BRIDGE_ORIGIN_INVALID"); }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password ||
      parsed.pathname !== "/" || parsed.search || parsed.hash || value !== parsed.origin) {
    throw abhBridgeConsumerFail_("BRIDGE_ORIGIN_INVALID");
  }
  return parsed.origin;
}

function abhBridgePostJson_(url, payload, origin) {
  const expectedOrigin = abhBridgeOrigin_(origin);
  let parsed;
  try { parsed = new URL(url); } catch (_) { throw abhBridgeConsumerFail_("BRIDGE_URL_INVALID"); }
  if (parsed.origin !== expectedOrigin || parsed.protocol !== "https:" ||
      parsed.username || parsed.password || parsed.search || parsed.hash ||
      ["/internal/bridge/poll", "/internal/bridge/ack"].indexOf(parsed.pathname) < 0) {
    throw abhBridgeConsumerFail_("BRIDGE_URL_NOT_ALLOWED");
  }
  const response = UrlFetchApp.fetch(parsed.toString(), {
    method: "post",
    contentType: "application/json",
    headers: { Accept: "application/json" },
    payload: JSON.stringify(payload),
    muteHttpExceptions: true,
    followRedirects: false
  });
  const status = response.getResponseCode();
  const raw = response.getContentText();
  if (typeof raw !== "string" || Utilities.newBlob(raw).getBytes().length > 24 * 1024) {
    throw abhBridgeConsumerFail_("BRIDGE_RESPONSE_TOO_LARGE");
  }
  if (status < 200 || status >= 300) throw abhBridgeConsumerFail_("BRIDGE_HTTP_STATUS_" + status);
  try { return JSON.parse(raw); } catch (_) { throw abhBridgeConsumerFail_("BRIDGE_RESPONSE_INVALID"); }
}

function abhBridgeNewId_(prefix, utilities) {
  const uuid = utilities.getUuid().replace(/-/g, "");
  if (!/^[A-Za-z0-9]{32}$/.test(uuid)) throw abhBridgeConsumerFail_("BRIDGE_ID_GENERATION_FAILED");
  return prefix + "_" + uuid;
}

function abhBridgeCommandOutcome_(command, dependencies) {
  try {
    return abhExecuteVerifiedQueueCommand_(command, dependencies);
  } catch (error) {
    const code = error && typeof error.code === "string" ? error.code : "BRIDGE_EXECUTION_UNAVAILABLE";
    const permanent = /^(DRAFT_COMMAND_INVALID|DRAFT_PAYLOAD_INVALID|DRAFT_COMMAND_ID_CONFLICT)$/.test(code);
    return {
      status: permanent ? "permanent_failure" : "retryable_failure",
      result: { code: /^[A-Z0-9_]{1,80}$/.test(code) ? code : "BRIDGE_EXECUTION_UNAVAILABLE" }
    };
  }
}

/**
 * Run one bounded poll cycle. Every batch is authenticated before the first
 * command side effect. Commands are executed sequentially and each outcome is
 * lease-fenced by a signed ACK. An ACK transport error aborts this cycle; the
 * executor ledger makes a later lease safe without repeating draft creation.
 */
function abhRunBridgePollCycle_(dependencies) {
  const deps = dependencies || {};
  const secret = deps.secret;
  const origin = abhBridgeOrigin_(deps.origin);
  const postJson = deps.postJson;
  const utilities = deps.utilities || Utilities;
  const now = deps.now || Date.now;
  const executionDependencies = deps.executionDependencies || {};
  if (typeof secret !== "string" || Utilities.newBlob(secret).getBytes().length < 32) {
    throw abhBridgeConsumerFail_("BRIDGE_SECRET_INVALID");
  }
  if (typeof postJson !== "function" || typeof now !== "function") {
    throw abhBridgeConsumerFail_("BRIDGE_TRANSPORT_UNAVAILABLE");
  }

  const pollNow = now();
  const requestId = abhBridgeNewId_("request", utilities);
  const nonce = abhBridgeNewId_("nonce", utilities);
  const poll = abhCreatePollRequest_(secret, pollNow, requestId, nonce);
  const response = postJson(origin + "/internal/bridge/poll", poll);
  const batch = abhVerifyBatchResponse_(response, secret, requestId, now());
  let acknowledged = 0;
  let completed = 0;
  let retryable = 0;
  let permanent = 0;

  for (let index = 0; index < batch.commands.length; index++) {
    const command = batch.commands[index];
    const outcome = abhBridgeCommandOutcome_(command, executionDependencies);
    const ack = abhCreateAcknowledgement_({
      ackId: abhBridgeNewId_("ack", utilities),
      commandId: command.commandId,
      leaseId: command.leaseId,
      clientId: "project-gmail-bridge",
      status: outcome.status,
      issuedAtMs: now(),
      result: outcome.result || { code: "NO_RESULT" }
    }, secret);
    const accepted = postJson(origin + "/internal/bridge/ack", ack);
    if (!accepted || ["accepted", "duplicate"].indexOf(accepted.kind) < 0 ||
        accepted.commandId !== command.commandId) {
      throw abhBridgeConsumerFail_("BRIDGE_ACK_RESPONSE_INVALID");
    }
    acknowledged++;
    if (outcome.status === "completed") completed++;
    else if (outcome.status === "retryable_failure") retryable++;
    else permanent++;
  }

  return {
    polled: batch.commands.length,
    acknowledged: acknowledged,
    completed: completed,
    retryable: retryable,
    permanent: permanent
  };
}

/**
 * Optional manually-invoked entry point. It performs no work until the owner
 * configures the HTTPS origin and distinct bridge secret in ScriptProperties.
 * Do not install a trigger as part of this source-only phase.
 */
function abhRunConfiguredBridgePollCycle_() {
  const properties = PropertiesService.getScriptProperties();
  const origin = properties.getProperty("ABH_GMAIL_BRIDGE_ORIGIN");
  const secret = properties.getProperty("ABH_GMAIL_BRIDGE_SECRET");
  return abhRunBridgePollCycle_({
    origin: origin,
    secret: secret,
    postJson: function(url, payload) { return abhBridgePostJson_(url, payload, origin); }
  });
}
