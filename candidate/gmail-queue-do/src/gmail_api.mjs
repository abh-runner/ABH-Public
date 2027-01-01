const API_ROOT = "https://gmail.googleapis.com/gmail/v1/users/me";
const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_RESPONSE_BYTES = 256_000;
const MAX_DRAFT_BODY_BYTES = 96_000;

function apiError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function validateAccessToken(token) {
  if (typeof token !== "string" || token.length < 16 || token.length > 8192 || /\s/.test(token)) throw apiError("GMAIL_ACCESS_TOKEN_INVALID");
}

function validateOptions({ timeoutMs, maxResponseBytes }) {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30_000) throw apiError("GMAIL_TIMEOUT_INVALID");
  if (!Number.isInteger(maxResponseBytes) || maxResponseBytes < 1024 || maxResponseBytes > 1_000_000) throw apiError("GMAIL_RESPONSE_LIMIT_INVALID");
}

async function readBoundedText(response, maxBytes) {
  const reader = response.body?.getReader?.();
  if (!reader) {
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) throw apiError("GMAIL_RESPONSE_TOO_LARGE");
    return text;
  }
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw apiError("GMAIL_RESPONSE_TOO_LARGE");
      }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(bytes);
}

function mapHttpError(status) {
  if (status === 401) return "GMAIL_UNAUTHORIZED";
  if (status === 403) return "GMAIL_FORBIDDEN";
  if (status === 404) return "GMAIL_NOT_FOUND";
  if (status === 429) return "GMAIL_RATE_LIMITED";
  if (status >= 500) return "GMAIL_UPSTREAM_ERROR";
  return "GMAIL_REQUEST_FAILED";
}

function encodeBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function encodeBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function encodeBase64Lines(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  const encoded = btoa(binary);
  return encoded.match(/.{1,76}/g)?.join("\r\n") ?? "";
}

function validateRecipients(value, code) {
  const list = Array.isArray(value) ? value : [value];
  if (list.length < 1 || list.length > 10 || list.some(address =>
    typeof address !== "string" || address.length > 254 ||
    !/^[A-Za-z0-9.!#$%&'*+=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/.test(address)
  )) throw apiError(code);
  if (list.join(", ").length > 900) throw apiError(code);
  return list;
}

function createRawTextMessage({ to, cc, bcc, subject, body }) {
  const toList = validateRecipients(to, "GMAIL_DRAFT_RECIPIENT_INVALID");
  const ccList = cc === undefined ? [] : validateRecipients(cc, "GMAIL_DRAFT_CC_INVALID");
  const bccList = bcc === undefined ? [] : validateRecipients(bcc, "GMAIL_DRAFT_BCC_INVALID");
  if (typeof subject !== "string" || !subject.trim() || new TextEncoder().encode(subject).byteLength > 600 || /[\r\n\x00-\x1f\x7f]/.test(subject)) {
    throw apiError("GMAIL_DRAFT_SUBJECT_INVALID");
  }
  if (typeof body !== "string" || new TextEncoder().encode(body).byteLength > MAX_DRAFT_BODY_BYTES || body.includes("\u0000")) {
    throw apiError("GMAIL_DRAFT_BODY_INVALID");
  }
  const encodedSubject = "=?UTF-8?B?" + encodeBase64(new TextEncoder().encode(subject)) + "?=";
  const normalizedBody = body.replace(/\r\n?/g, "\n").replace(/\n/g, "\r\n");
  const bodyBytes = new TextEncoder().encode(normalizedBody);
  const headers = [
    "To: " + toList.join(", "),
    ...(ccList.length ? ["Cc: " + ccList.join(", ")] : []),
    ...(bccList.length ? ["Bcc: " + bccList.join(", ")] : []),
    "Subject: " + encodedSubject,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=UTF-8",
    "Content-Transfer-Encoding: base64",
  ];
  const mime = headers.join("\r\n") + "\r\n\r\n" + encodeBase64Lines(bodyBytes);
  return encodeBase64Url(new TextEncoder().encode(mime));
}

export function createGmailApi({
  accessToken,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
}) {
  validateAccessToken(accessToken);
  validateOptions({ timeoutMs, maxResponseBytes });
  if (typeof fetchImpl !== "function") throw apiError("GMAIL_FETCH_UNAVAILABLE");

  async function request(path, { query, method = "GET", jsonBody } = {}) {
    const url = new URL(API_ROOT + "/" + path);
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value === undefined || value === null || value === "") continue;
        if (Array.isArray(value)) {
          for (const item of value) url.searchParams.append(key, String(item));
        } else url.searchParams.set(key, String(value));
      }
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      let response;
      try {
        response = await fetchImpl(url.toString(), {
          method,
          headers: {
            Authorization: "Bearer " + accessToken,
            Accept: "application/json",
            ...(jsonBody === undefined ? {} : { "Content-Type": "application/json" }),
          },
          ...(jsonBody === undefined ? {} : { body: JSON.stringify(jsonBody) }),
          redirect: "error",
          signal: controller.signal,
        });
      } catch {
        throw apiError(controller.signal.aborted ? "GMAIL_TIMEOUT" : "GMAIL_NETWORK_ERROR");
      }
      const length = Number(response.headers?.get?.("content-length") || 0);
      if (Number.isFinite(length) && length > maxResponseBytes) throw apiError("GMAIL_RESPONSE_TOO_LARGE");
      const responseBody = await readBoundedText(response, maxResponseBytes);
      if (!response.ok) throw apiError(mapHttpError(response.status));
      let parsed;
      try { parsed = JSON.parse(responseBody); } catch { throw apiError("GMAIL_INVALID_JSON"); }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw apiError("GMAIL_INVALID_RESPONSE");
      return parsed;
    } finally { clearTimeout(timer); }
  }

  return Object.freeze({
    async getProfile() {
      const profile = await request("profile");
      if (typeof profile.emailAddress !== "string" || !profile.emailAddress.includes("@")) throw apiError("GMAIL_PROFILE_INVALID");
      return {
        emailAddress: profile.emailAddress,
        messagesTotal: Number.isSafeInteger(profile.messagesTotal) ? profile.messagesTotal : null,
        threadsTotal: Number.isSafeInteger(profile.threadsTotal) ? profile.threadsTotal : null,
        historyId: typeof profile.historyId === "string" ? profile.historyId : null,
      };
    },

    async listMessages({ query = "", maxResults = 25, pageToken } = {}) {
      if (typeof query !== "string" || query.length > 512) throw apiError("GMAIL_QUERY_INVALID");
      if (!Number.isInteger(maxResults) || maxResults < 1 || maxResults > 100) throw apiError("GMAIL_PAGE_SIZE_INVALID");
      if (pageToken !== undefined && (typeof pageToken !== "string" || !pageToken || pageToken.length > 2048)) throw apiError("GMAIL_PAGE_TOKEN_INVALID");
      const result = await request("messages", { query: { q: query, maxResults, pageToken } });
      if (result.messages !== undefined && !Array.isArray(result.messages)) throw apiError("GMAIL_MESSAGES_INVALID");
      const messages = (result.messages || []).map(item => {
        if (!item || typeof item.id !== "string" || typeof item.threadId !== "string") throw apiError("GMAIL_MESSAGES_INVALID");
        return { id: item.id, threadId: item.threadId };
      });
      return {
        messages,
        nextPageToken: typeof result.nextPageToken === "string" ? result.nextPageToken : null,
        resultSizeEstimate: Number.isSafeInteger(result.resultSizeEstimate) ? result.resultSizeEstimate : null,
      };
    },

    async getMessage(messageId, { format = "metadata", metadataHeaders = ["From", "To", "Subject", "Date"] } = {}) {
      if (typeof messageId !== "string" || !/^[A-Za-z0-9_-]{1,256}$/.test(messageId)) throw apiError("GMAIL_MESSAGE_ID_INVALID");
      if (!["metadata", "full", "minimal"].includes(format)) throw apiError("GMAIL_FORMAT_INVALID");
      if (!Array.isArray(metadataHeaders) || metadataHeaders.length > 20 || metadataHeaders.some(header => typeof header !== "string" || header.length > 80)) {
        throw apiError("GMAIL_METADATA_HEADERS_INVALID");
      }
      const query = { format };
      if (format === "metadata") query.metadataHeaders = [...new Set(metadataHeaders)];
      const message = await request("messages/" + encodeURIComponent(messageId), { query });
      if (typeof message.id !== "string" || typeof message.threadId !== "string") throw apiError("GMAIL_MESSAGE_INVALID");
      return message;
    },

    async createDraft({ to, cc, bcc, subject, body }) {
      const raw = createRawTextMessage({ to, cc, bcc, subject, body });
      const result = await request("drafts", { method: "POST", jsonBody: { message: { raw } } });
      if (typeof result.id !== "string" || !result.id || !result.message ||
          typeof result.message.id !== "string" || typeof result.message.threadId !== "string") {
        throw apiError("GMAIL_DRAFT_RESPONSE_INVALID");
      }
      return { id: result.id, messageId: result.message.id, threadId: result.message.threadId };
    },
  });
}
