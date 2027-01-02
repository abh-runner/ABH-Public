import { buildAuthorizationUrl, constantTimeEqual, createOAuthState, createPkcePair, validateOAuthCallback } from "./oauth.mjs";
import { createOAuthStateStore, GmailOAuthStateDurableObject } from "./oauth_state_store.mjs";
import { createGoogleOAuthTokenClient } from "./oauth_tokens.mjs";
import { createGmailApi } from "./gmail_api.mjs";
import { createGmailTokenVault } from "./token_vault.mjs";
import { createGmailPrivateBridgeService } from "./gmail_private_bridge_service.mjs";
import { GmailCommandQueueDurableObject } from "./gmail_command_queue_do.mjs";

const EXPECTED_MAILBOX = "fadhelkhaled215@gmail.com";
const COOKIE_NAME = "__Host-abh_gmail_oauth";
const ALLOWED_SCOPES = new Set([
  "https://www.googleapis.com/auth/gmail.readonly",
  "https://www.googleapis.com/auth/gmail.compose",
]);
const NO_STORE = "no-store";
const MAX_BRIDGE_REQUEST_BYTES = 24 * 1024;

function response(body, status = 200, headers = {}) {
  return new Response(body, { status, headers: { "cache-control": NO_STORE, "content-type": "text/plain; charset=utf-8", ...headers } });
}
function jsonResponse(body, status = 200) {
  return Response.json(body, { status, headers: { "cache-control": NO_STORE } });
}
function bridgeError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}
async function readBoundedRequestText(request, maxBytes) {
  const declaredLength = Number(request.headers.get("content-length") || 0);
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) throw bridgeError("BRIDGE_REQUEST_TOO_LARGE");
  const reader = request.body?.getReader?.();
  if (!reader) return "";
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw bridgeError("BRIDGE_REQUEST_TOO_LARGE");
      }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(bytes);
}
function clearCookie() {
  return COOKIE_NAME + "=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax";
}
function getCookie(request, name) {
  const raw = request.headers.get("cookie") || "";
  const found = raw.split(";").map(part => part.trim()).find(part => part.startsWith(name + "="));
  return found ? found.slice(name.length + 1) : null;
}
function base64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
async function sha256(value, cryptoImpl = globalThis.crypto) {
  const digest = await cryptoImpl.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return base64Url(new Uint8Array(digest));
}
function requiredConfig(env) {
  for (const key of ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GMAIL_REDIRECT_URI", "GMAIL_TOKEN_ENCRYPTION_KEY"]) {
    if (typeof env[key] !== "string" || !env[key].trim()) throw new Error("GMAIL_CONFIG_MISSING");
  }
  const scopes = typeof env.GMAIL_OAUTH_SCOPES === "string"
    ? [...new Set(env.GMAIL_OAUTH_SCOPES.split(/[ ,]+/).filter(Boolean))]
    : [];
  if (!scopes.length || scopes.some(scope => !ALLOWED_SCOPES.has(scope)) ||
      !scopes.includes("https://www.googleapis.com/auth/gmail.readonly")) {
    throw new Error("GMAIL_SCOPES_NOT_APPROVED");
  }
  return { scopes };
}

async function handleStart(request, env) {
  if (request.method !== "GET") return response("Method not allowed", 405, { allow: "GET" });
  try {
    if (typeof env.GMAIL_OAUTH_OWNER_TOKEN !== "string" || env.GMAIL_OAUTH_OWNER_TOKEN.length < 32) {
      return response("GMAIL_OWNER_AUTH_NOT_CONFIGURED", 503);
    }
    const authorization = request.headers.get("authorization") || "";
    const suppliedToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
    if (!constantTimeEqual(suppliedToken, env.GMAIL_OAUTH_OWNER_TOKEN)) {
      return response("Unauthorized", 401, { "www-authenticate": "Bearer" });
    }
    const { scopes } = requiredConfig(env);
    if (!env.GMAIL_OAUTH_STATE) throw new Error("GMAIL_STATE_STORE_UNAVAILABLE");
    const state = createOAuthState();
    const pkce = await createPkcePair();
    const browserNonce = createOAuthState();
    const bindingHash = await sha256(browserNonce);
    const store = createOAuthStateStore({ namespace: env.GMAIL_OAUTH_STATE });
    await store.consumeStartQuota();
    await store.create({ state, verifier: pkce.verifier, bindingHash });
    const location = buildAuthorizationUrl({
      clientId: env.GOOGLE_CLIENT_ID,
      redirectUri: env.GMAIL_REDIRECT_URI,
      state,
      codeChallenge: pkce.challenge,
      scopes,
      prompt: "consent",
    });
    return response("Continue to Google to authorize the designated ABH mailbox.", 302, {
      location,
      "set-cookie": COOKIE_NAME + "=" + browserNonce + "; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax",
    });
  } catch (error) {
    const code = typeof error?.code === "string" ? error.code
      : error?.message === "GMAIL_CONFIG_MISSING" ? "GMAIL_CONFIG_MISSING"
      : error?.message === "GMAIL_SCOPES_NOT_APPROVED" ? "GMAIL_SCOPES_NOT_APPROVED"
      : "GMAIL_OAUTH_START_FAILED";
    const status = code === "GMAIL_CONFIG_MISSING" || code === "GMAIL_SCOPES_NOT_APPROVED" ? 503
      : code === "OAUTH_STATE_RATE_LIMITED" ? 429 : 500;
    return response(code, status);
  }
}

async function handleCallback(request, env) {
  const cookie = getCookie(request, COOKIE_NAME);
  const finish = (body, status) => response(body, status, { "set-cookie": clearCookie() });
  if (request.method !== "GET") return finish("Method not allowed", 405);
  try {
    const { scopes } = requiredConfig(env);
    if (!env.GMAIL_OAUTH_STATE) throw new Error("GMAIL_STATE_STORE_UNAVAILABLE");
    if (!cookie || !/^[A-Za-z0-9_-]{43}$/.test(cookie)) return finish("OAuth browser session is missing or expired.", 400);
    const url = new URL(request.url);
    const stateValues = url.searchParams.getAll("state");
    if (stateValues.length !== 1) return finish("OAuth callback is invalid.", 400);
    const state = stateValues[0];
    const callback = validateOAuthCallback({
      requestUrl: request.url,
      expectedRedirectUri: env.GMAIL_REDIRECT_URI,
      expectedState: state,
    });
    const bindingHash = await sha256(cookie);
    const store = createOAuthStateStore({ namespace: env.GMAIL_OAUTH_STATE });
    const transaction = await store.consume(callback.state, bindingHash);
    const tokenClient = createGoogleOAuthTokenClient({
      clientId: env.GOOGLE_CLIENT_ID,
      clientSecret: env.GOOGLE_CLIENT_SECRET,
    });
    const tokens = await tokenClient.exchangeAuthorizationCode({
      code: callback.code,
      redirectUri: env.GMAIL_REDIRECT_URI,
      codeVerifier: transaction.verifier,
    });
    if (!tokens.refreshToken) return finish("Google did not return an offline refresh token. Revoke the grant and restart consent.", 409);
    if (typeof tokens.scope !== "string") return finish("Google did not confirm the granted scopes.", 403);
    const granted = new Set(tokens.scope.split(/\s+/).filter(Boolean));
    const grantedScopes = [...granted];
    if (scopes.some(scope => !granted.has(scope)) ||
        grantedScopes.some(scope => !ALLOWED_SCOPES.has(scope) || !scopes.includes(scope))) {
      return finish("Google granted a scope set that does not exactly match ABH approved Gmail scopes.", 403);
    }
    const gmail = createGmailApi({ accessToken: tokens.accessToken });
    const profile = await gmail.getProfile();
    if (profile.emailAddress.toLowerCase() !== EXPECTED_MAILBOX) {
      return finish("The authorized Google account does not match the designated ABH mailbox.", 403);
    }
    const vault = createGmailTokenVault({
      namespace: env.GMAIL_OAUTH_STATE,
      encryptionKey: env.GMAIL_TOKEN_ENCRYPTION_KEY,
      expectedMailbox: EXPECTED_MAILBOX,
    });
    await vault.save({ refreshToken: tokens.refreshToken, mailboxEmail: profile.emailAddress, scopes });
    return finish("Gmail authorization completed for the designated ABH mailbox. No messages were read or sent.", 200);
  } catch (error) {
    const message = typeof error?.code === "string" && /^(?:OAUTH_|GMAIL_)[A-Z0-9_]+$/.test(error.code)
      ? error.code
      : error?.message === "GMAIL_CONFIG_MISSING" ? "GMAIL_CONFIG_MISSING"
      : error?.message === "GMAIL_SCOPES_NOT_APPROVED" ? "GMAIL_SCOPES_NOT_APPROVED"
      : "GMAIL_OAUTH_CALLBACK_FAILED";
    return finish(message, 400);
  }
}

async function handleBridge(request, env, operation) {
  if (request.method !== "POST") return jsonResponse({ error: "METHOD_NOT_ALLOWED" }, 405);
  const secretName = operation === "enqueue" ? "GMAIL_ENQUEUE_SECRET" : "GMAIL_BRIDGE_SECRET";
  const secret = env[secretName];
  if (typeof secret !== "string" || new TextEncoder().encode(secret).byteLength < 32) {
    return jsonResponse({ error: "BRIDGE_NOT_CONFIGURED" }, 503);
  }
  if (!env.GMAIL_COMMAND_QUEUE ||
      typeof env.GMAIL_COMMAND_QUEUE.idFromName !== "function" ||
      typeof env.GMAIL_COMMAND_QUEUE.get !== "function") {
    return jsonResponse({ error: "BRIDGE_QUEUE_UNAVAILABLE" }, 503);
  }
  try {
    const raw = await readBoundedRequestText(request, MAX_BRIDGE_REQUEST_BYTES);
    let body;
    try { body = JSON.parse(raw); } catch { return jsonResponse({ error: "BRIDGE_REQUEST_INVALID" }, 400); }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return jsonResponse({ error: "BRIDGE_REQUEST_INVALID" }, 400);
    }
    const id = env.GMAIL_COMMAND_QUEUE.idFromName("project-gmail-bridge");
    const queueStub = env.GMAIL_COMMAND_QUEUE.get(id);
    const service = createGmailPrivateBridgeService({
      queueStub,
      secret,
      ownerApprovalSecret: env.GMAIL_DRAFT_APPROVAL_SECRET,
    });
    const result = operation === "poll" ? await service.handlePoll(body)
      : operation === "ack" ? await service.handleAcknowledgement(body)
      : await service.handleEnqueue(body);
    return jsonResponse(result, 200);
  } catch (error) {
    const rawCode = typeof error?.code === "string" ? error.code : "";
    const code = rawCode === "QUEUE_IDEMPOTENCY_CONFLICT" ? "BRIDGE_IDEMPOTENCY_CONFLICT"
      : rawCode === "QUEUE_ACK_STALE_LEASE" ? "BRIDGE_ACK_STALE_LEASE"
      : rawCode === "QUEUE_ACK_CONFLICT" ? "BRIDGE_ACK_CONFLICT"
      : /^BRIDGE_[A-Z0-9_]+$/.test(rawCode) ? rawCode : "BRIDGE_REQUEST_FAILED";
    const status = code === "BRIDGE_REQUEST_TOO_LARGE" ? 413
      : code === "BRIDGE_QUEUE_UNAVAILABLE" || code === "BRIDGE_SECRET_INVALID" || code === "BRIDGE_OWNER_APPROVAL_NOT_CONFIGURED" ? 503
      : code === "BRIDGE_ACK_STALE_LEASE" || code === "BRIDGE_ACK_CONFLICT" ? 409
      : code === "BRIDGE_REPLAY_DETECTED" || code === "BRIDGE_IDEMPOTENCY_CONFLICT" ? 409
      : code === "BRIDGE_SIGNATURE_INVALID" || code === "BRIDGE_POLL_PEER_INVALID" ? 401
      : 400;
    return jsonResponse({ error: code }, status);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/oauth/start" || url.pathname === "/oauth/callback") {
      return url.pathname === "/oauth/start" ? handleStart(request, env) : handleCallback(request, env);
    }
    if (url.pathname === "/internal/bridge/poll") return handleBridge(request, env, "poll");
    if (url.pathname === "/internal/bridge/ack") return handleBridge(request, env, "ack");
    if (url.pathname === "/internal/bridge/enqueue") return handleBridge(request, env, "enqueue");
    return response("Not found", 404);
  },
};

export { GmailOAuthStateDurableObject, GmailCommandQueueDurableObject };
