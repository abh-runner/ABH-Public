const GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth";
const PKCE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;

function oauthError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function requireCrypto(cryptoImpl) {
  if (!cryptoImpl?.getRandomValues || !cryptoImpl?.subtle?.digest) throw oauthError("OAUTH_CRYPTO_UNAVAILABLE");
  return cryptoImpl;
}

export function constantTimeEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  const a = new TextEncoder().encode(left);
  const b = new TextEncoder().encode(right);
  let difference = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) difference |= (a[index] || 0) ^ (b[index] || 0);
  return difference === 0;
}

export function validateRedirectUri(candidate, expected) {
  if (typeof candidate !== "string" || typeof expected !== "string" || candidate !== expected) throw oauthError("OAUTH_REDIRECT_URI_MISMATCH");
  let parsed;
  try { parsed = new URL(candidate); } catch { throw oauthError("OAUTH_REDIRECT_URI_INVALID"); }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.search || parsed.hash) throw oauthError("OAUTH_REDIRECT_URI_INVALID");
  return parsed.toString();
}

export function validatePkceVerifier(verifier) {
  if (typeof verifier !== "string" || !PKCE_VERIFIER_PATTERN.test(verifier)) throw oauthError("OAUTH_PKCE_VERIFIER_INVALID");
  return verifier;
}

export async function createPkcePair({ cryptoImpl = globalThis.crypto } = {}) {
  const cryptoApi = requireCrypto(cryptoImpl);
  const random = new Uint8Array(32);
  cryptoApi.getRandomValues(random);
  const verifier = toBase64Url(random);
  const digest = await cryptoApi.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return { verifier, challenge: toBase64Url(new Uint8Array(digest)), method: "S256" };
}

export function createOAuthState({ cryptoImpl = globalThis.crypto } = {}) {
  const cryptoApi = requireCrypto(cryptoImpl);
  const random = new Uint8Array(32);
  cryptoApi.getRandomValues(random);
  return toBase64Url(random);
}

export function buildAuthorizationUrl({ clientId, redirectUri, state, codeChallenge, scopes, prompt }) {
  if (typeof clientId !== "string" || !clientId.trim() || clientId.length > 512) throw oauthError("OAUTH_CLIENT_ID_INVALID");
  validateRedirectUri(redirectUri, redirectUri);
  if (typeof state !== "string" || state.length < 32 || state.length > 256) throw oauthError("OAUTH_STATE_INVALID");
  if (typeof codeChallenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) throw oauthError("OAUTH_PKCE_CHALLENGE_INVALID");
  if (!Array.isArray(scopes) || scopes.length === 0 || scopes.length > 10 ||
      scopes.some(scope => typeof scope !== "string" || !/^https:\/\/www\.googleapis\.com\/auth\/[a-zA-Z0-9._-]+$/.test(scope))) {
    throw oauthError("OAUTH_SCOPES_INVALID");
  }
  const url = new URL(GOOGLE_AUTH_ENDPOINT);
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", [...new Set(scopes)].join(" "));
  url.searchParams.set("state", state);
  url.searchParams.set("code_challenge", codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("access_type", "offline");
  url.searchParams.set("include_granted_scopes", "true");
  if (prompt !== undefined) {
    if (prompt !== "consent" && prompt !== "select_account") throw oauthError("OAUTH_PROMPT_INVALID");
    url.searchParams.set("prompt", prompt);
  }
  return url.toString();
}

export function validateOAuthCallback({ requestUrl, expectedRedirectUri, expectedState }) {
  validateRedirectUri(expectedRedirectUri, expectedRedirectUri);
  let callback;
  try { callback = new URL(requestUrl); } catch { throw oauthError("OAUTH_CALLBACK_URL_INVALID"); }
  if (callback.origin + callback.pathname !== expectedRedirectUri) throw oauthError("OAUTH_REDIRECT_URI_MISMATCH");
  for (const key of ["state", "code", "error"]) {
    if (callback.searchParams.getAll(key).length > 1) throw oauthError("OAUTH_CALLBACK_PARAMETER_DUPLICATE");
  }
  const returnedState = callback.searchParams.get("state");
  if (!returnedState || !constantTimeEqual(returnedState, expectedState)) throw oauthError("OAUTH_STATE_MISMATCH");
  if (callback.searchParams.get("error")) throw oauthError("OAUTH_PROVIDER_DENIED");
  const code = callback.searchParams.get("code");
  if (typeof code !== "string" || !code || code.length > 2048 || /\s/.test(code)) throw oauthError("OAUTH_CODE_INVALID");
  return { code, state: returnedState };
}
