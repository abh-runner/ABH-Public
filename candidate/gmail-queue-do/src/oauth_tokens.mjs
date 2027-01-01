import { validatePkceVerifier, validateRedirectUri } from "./oauth.mjs";

const GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";
const MAX_RESPONSE_BYTES = 16384;

function tokenError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

async function readBoundedText(response, maxBytes) {
  const reader = response.body?.getReader?.();
  if (!reader) {
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) throw tokenError("OAUTH_TOKEN_RESPONSE_TOO_LARGE");
    return text;
  }
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch {}
      throw tokenError("OAUTH_TOKEN_RESPONSE_TOO_LARGE");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(bytes);
}

function validateTokenResponse(value, { requireRefreshToken }) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw tokenError("OAUTH_TOKEN_RESPONSE_INVALID");
  if (typeof value.access_token !== "string" || value.access_token.length < 20 || value.access_token.length > 8192) {
    throw tokenError("OAUTH_ACCESS_TOKEN_INVALID");
  }
  if (value.token_type !== "Bearer") throw tokenError("OAUTH_TOKEN_TYPE_INVALID");
  if (!Number.isInteger(value.expires_in) || value.expires_in < 60 || value.expires_in > 86400) {
    throw tokenError("OAUTH_TOKEN_EXPIRY_INVALID");
  }
  if (requireRefreshToken && (typeof value.refresh_token !== "string" || value.refresh_token.length < 20 || value.refresh_token.length > 8192)) {
    throw tokenError("OAUTH_REFRESH_TOKEN_MISSING");
  }
  if (value.refresh_token !== undefined && (typeof value.refresh_token !== "string" || value.refresh_token.length < 20 || value.refresh_token.length > 8192)) {
    throw tokenError("OAUTH_REFRESH_TOKEN_INVALID");
  }
  return {
    accessToken: value.access_token,
    tokenType: "Bearer",
    expiresIn: value.expires_in,
    refreshToken: value.refresh_token,
    scope: typeof value.scope === "string" ? value.scope : null,
  };
}

function makeClient({ clientId, clientSecret, fetchImpl = globalThis.fetch, timeoutMs = 10000, maxResponseBytes = MAX_RESPONSE_BYTES }) {
  if (typeof clientId !== "string" || !clientId.trim() || clientId.length > 512) throw tokenError("OAUTH_CLIENT_ID_INVALID");
  if (typeof clientSecret !== "string" || clientSecret.length < 8 || clientSecret.length > 2048) throw tokenError("OAUTH_CLIENT_SECRET_INVALID");
  if (typeof fetchImpl !== "function") throw tokenError("OAUTH_FETCH_INVALID");
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 30000) throw tokenError("OAUTH_TIMEOUT_INVALID");
  if (!Number.isInteger(maxResponseBytes) || maxResponseBytes < 1024 || maxResponseBytes > 65536) throw tokenError("OAUTH_RESPONSE_LIMIT_INVALID");

  async function post(fields, requireRefreshToken) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      let response;
      try {
        response = await fetchImpl(GOOGLE_TOKEN_ENDPOINT, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
          body: new URLSearchParams(fields),
          redirect: "error",
          signal: controller.signal,
        });
      } catch {
        throw tokenError(controller.signal.aborted ? "OAUTH_TOKEN_TIMEOUT" : "OAUTH_TOKEN_NETWORK_ERROR");
      }
      const length = Number(response.headers?.get?.("content-length") || 0);
      if (Number.isFinite(length) && length > maxResponseBytes) throw tokenError("OAUTH_TOKEN_RESPONSE_TOO_LARGE");
      const text = await readBoundedText(response, maxResponseBytes);
      let value;
      try { value = JSON.parse(text); } catch { throw tokenError("OAUTH_TOKEN_RESPONSE_INVALID"); }
      if (!response.ok) {
        const status = response.status;
        throw tokenError(status === 400 ? "OAUTH_TOKEN_REJECTED" : status === 401 ? "OAUTH_TOKEN_UNAUTHORIZED" : status === 429 ? "OAUTH_TOKEN_RATE_LIMITED" : "OAUTH_TOKEN_PROVIDER_ERROR");
      }
      return validateTokenResponse(value, { requireRefreshToken });
    } finally {
      clearTimeout(timer);
    }
  }

  return Object.freeze({ post });
}

/** Exchange a one-time authorization code. Keep clientSecret in a Worker secret. */
export function createGoogleOAuthTokenClient(options) {
  const client = makeClient(options);
  return Object.freeze({
    async exchangeAuthorizationCode({ code, redirectUri, codeVerifier }) {
      if (typeof code !== "string" || !code || code.length > 2048 || /\s/.test(code)) throw tokenError("OAUTH_CODE_INVALID");
      validateRedirectUri(redirectUri, redirectUri);
      validatePkceVerifier(codeVerifier);
      return client.post({
        client_id: options.clientId,
        client_secret: options.clientSecret,
        code,
        code_verifier: codeVerifier,
        grant_type: "authorization_code",
        redirect_uri: redirectUri,
      }, true);
    },
    async refreshAccessToken({ refreshToken }) {
      if (typeof refreshToken !== "string" || refreshToken.length < 20 || refreshToken.length > 8192) throw tokenError("OAUTH_REFRESH_TOKEN_INVALID");
      return client.post({
        client_id: options.clientId,
        client_secret: options.clientSecret,
        refresh_token: refreshToken,
        grant_type: "refresh_token",
      }, false);
    },
  });
}
