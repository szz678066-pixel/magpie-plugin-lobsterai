import {
  ACCESS_LEAD_MS,
  CLIENT_CAPABILITIES,
  CLIENT_CAPABILITIES_HEADER,
  CLIENT_VERSION,
  CLIENT_VERSION_HEADER,
  ENTERPRISE_ID_HEADER,
  ENTERPRISE_MODE_HEADER,
  PROVIDER,
  ROTATED_TOKEN_TTL_MS,
  WINDOWS_CLIENT_USER_AGENT,
} from "./constants.mjs";
import { refreshTokens, tokenExpiry } from "./auth.mjs";
import { modelInfo } from "./catalog.mjs";
import { applyIdentity } from "./identity.mjs";
import { asRecord, parseJson } from "./util.mjs";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, renameSync, mkdirSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";

const refreshing = new Map();
const rotated = new Map();

function signedOut(message) {
  return Object.assign(new Error(message), { signIn: "expired" });
}

async function readAuth(getAuth) {
  if (!getAuth) return null;
  try {
    return await getAuth();
  } catch {
    return null;
  }
}

export function accessUsable(access, expires, lead = ACCESS_LEAD_MS) {
  if (typeof access !== "string" || !access) return false;
  const end = Number(expires) || tokenExpiry(access);
  return !end || end - Date.now() > lead;
}

function authState(auth) {
  if (!auth || typeof auth !== "object") return null;
  const access = typeof auth.access === "string" ? auth.access : "";
  const refresh = typeof auth.refresh === "string" ? auth.refresh : "";
  if (!access && !refresh) return null;
  return {
    ...auth,
    access,
    refresh,
    expires: Number(auth.expires) || tokenExpiry(access),
  };
}

function pruneRotated() {
  const now = Date.now();
  for (const [key, value] of rotated) {
    if (value.until <= now) rotated.delete(key);
  }
}

function rememberRotated(refresh, next) {
  pruneRotated();
  const prev = rotated.get(refresh);
  rotated.set(refresh, {
    ...next,
    until: Math.max(prev?.until || 0, Date.now() + LEDGER_TTL_MS),
  });
}

function followChain(rt) {
  let cur = String(rt || "")
  const seen = new Set()
  let lastEntry = null
  for (let i = 0; i < 20 && cur && !seen.has(cur); i++) {
    seen.add(cur)
    const e = rotated.get(cur)
    if (!e || !e.refresh || !e.access || e.until <= Date.now()) break
    lastEntry = e
    cur = e.refresh
  }
  return lastEntry
}

function latestAuth(auth, latest) {
  const base = authState(auth);
  const newer = authState(latest);
  const current =
    base && newer
      ? {
          ...base,
          ...newer,
          access: newer.access || base.access,
          refresh: newer.refresh || base.refresh,
          expires: Number(newer.expires) || Number(base.expires) || tokenExpiry(newer.access || base.access),
        }
      : newer ?? base;
  if (!current?.refresh) return current;
  pruneRotated();
  const rotatedEntry = followChain(current.refresh);
  if (rotatedEntry && rotatedEntry.access) {
    return {
      ...current,
      access: rotatedEntry.access,
      refresh: rotatedEntry.refresh,
      expires: Number(rotatedEntry.expires) || tokenExpiry(rotatedEntry.access),
    };
  }
  return current;
}

// local patch: magpie-plugin-lobsterai v1 (slot-exact saveAuth + cross-proc lock + rotated ledger + ban guard) — rotated ledger persisted on D drive so restart never loses rotated RT
const ROT_LEDGER_DIR = process.env.MAGPIE_LOBSTERAI_STATE_DIR || "D:/MagpieData/lobsterai"
const ROT_LEDGER_FILE = join(ROT_LEDGER_DIR, "rotated-ledger.json")
try { mkdirSync(ROT_LEDGER_DIR, { recursive: true }) } catch {}
function loadRotLedger() {
  try { return JSON.parse(readFileSync(ROT_LEDGER_FILE, "utf8")) || {} } catch { return {} }
}
function persistRotLedger() {
  try {
    const out = {}
    for (const [k, v] of rotated) out[k] = { access: v.access, refresh: v.refresh, expires: v.expires, until: v.until }
    const tmp = `${ROT_LEDGER_FILE}.${process.pid}.tmp`
    writeFileSync(tmp, JSON.stringify(out), "utf8")
    renameSync(tmp, ROT_LEDGER_FILE)
  } catch {}
}
function initRotLedger() {
  const d = loadRotLedger()
  for (const [k, v] of Object.entries(d)) {
    if (v && Number(v.until) > Date.now() && v.access && v.refresh && k !== v.refresh) rotated.set(k, v)
  }
}
initRotLedger()

// Extend rotated retention to 30 days when stored (until next re-login replaces it); in-memory prune still respects ledger TTL
const LEDGER_TTL_MS = 30 * 24 * 3600 * 1000

// cross-process file lock keyed by refresh token hash so two magpie-bun processes never spend same RT concurrently
async function withRtLock(refreshToken, fn) {
  const crypto = await import("node:crypto")
  const h = crypto.createHash("sha256").update(String(refreshToken)).digest("hex").slice(0, 24)
  const lockDir = join(ROT_LEDGER_DIR, `rt-${h}.lock`)
  const deadline = Date.now() + 35000
  for (;;) {
    try { mkdirSync(lockDir); break } catch (e) {
      if (e?.code !== "EEXIST") break
      try {
        if (Date.now() - statSync(lockDir).mtimeMs > 60000) { rmSync(lockDir, { recursive: true, force: true }); continue }
      } catch {}
      if (Date.now() > deadline) break
      await new Promise(r => setTimeout(r, 200))
    }
  }
  try { return await fn() }
  finally { try { rmSync(lockDir, { recursive: true, force: true }) } catch {} }
}

function resolveSlotPath(auth) {
  // never write sub-account's rotated tokens to main slot without verifying account identity on disk
  try {
    const cfgDir = process.env.MAGPIE_CONFIG_DIR || join(homedir(), ".config", "magpie")
    const raw = JSON.parse(readFileSync(join(cfgDir, "plugin-auth.json"), "utf8")) || {}
    for (const [key, rec] of Object.entries(raw)) {
      if (key !== PROVIDER && !key.startsWith(PROVIDER + "#")) continue
      if (!rec || typeof rec !== "object") continue
      // match exact refresh token (most reliable) or exact access token
      if (auth?.refresh && rec.refresh === auth.refresh) {
        return key === PROVIDER ? { id: PROVIDER } : { id: PROVIDER, account: key.slice(PROVIDER.length + 1) }
      }
    }
    for (const [key, rec] of Object.entries(raw)) {
      if (key !== PROVIDER && !key.startsWith(PROVIDER + "#")) continue
      if (auth?.access && rec?.access === auth.access) {
        return key === PROVIDER ? { id: PROVIDER } : { id: PROVIDER, account: key.slice(PROVIDER.length + 1) }
      }
    }
  } catch {}
  return null
}

async function saveAuth(client, auth, next) {
  const slotPath = resolveSlotPath(auth)
  // CRITICAL FIX: never fall back to writing main slot { id: PROVIDER } when slot cannot be verified — prevents cross-account overwrite
  if (!slotPath) {
    console.warn("[magpie-plugin-lobsterai] 未能在 plugin-auth.json 精确匹配槽位，跳过写回以保护其他账号；轮换 token 已存持久化台账")
    return false
  }
  // Direct atomic disk write under lock fallback when client.auth.set targets wrong account; use host client.auth.set with exact path first
  if (!client?.auth?.set) return false
  let lastErr = null
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await client.auth.set({
        path: slotPath,
        body: {
          ...auth,
          access: next.access,
          refresh: next.refresh,
          expires: next.expires,
        },
      })
      return true
    } catch (e) {
      lastErr = e
      await new Promise(r => setTimeout(r, 300 * (attempt + 1)))
    }
  }
  // Fallback: atomic direct disk write to exact slot (matching host schema) so rotated RT is never lost after crash
  try {
    const cfgDir = process.env.MAGPIE_CONFIG_DIR || join(homedir(), ".config", "magpie")
    const p = join(cfgDir, "plugin-auth.json")
    const all = JSON.parse(readFileSync(p, "utf8"))
    const keyStr = slotPath.account ? `${slotPath.id}#${slotPath.account}` : slotPath.id
    if (all[keyStr] && (all[keyStr].refresh === auth.refresh)) {
      all[keyStr] = { ...all[keyStr], access: next.access, refresh: next.refresh, expires: next.expires }
      const tmp = `${p}.lb-${
        process.pid
      }.tmp`
      writeFileSync(tmp, JSON.stringify(all, null, 2), "utf8")
      renameSync(tmp, p)
      return true
    }
  } catch (e2) { lastErr = e2 }
  console.error("[magpie-plugin-lobsterai] saveAuth 写回失败:", lastErr?.message || lastErr)
  return false
}

export async function refreshAuth(auth, { getAuth, client, fetchImpl = fetch } = {}) {
  const current = latestAuth(auth, await readAuth(getAuth))
  if (!current?.refresh) {
    throw signedOut("LobsterAI 账号没有 refresh token，请重新登录")
  }
  const key = current.refresh
  const pending = refreshing.get(key)
  if (pending) {
    const result = await pending
    return { ...current, ...result, expires: Number(result.expires) || tokenExpiry(result.access) }
  }
  const promise = withRtLock(key, async () => {
    // Re-read latest ledger inside lock in case another process just rotated it
    initRotLedger()
    pruneRotated()
    const afterLock = followChain(key)
    if (afterLock && afterLock.access) {
      await saveAuth(client, { ...auth, refresh: key }, afterLock)
      return { access: afterLock.access, refresh: afterLock.refresh, expires: afterLock.expires }
    }
    const tokens = await refreshTokens(key, (u, init) => (fetchImpl && fetchImpl !== fetch ? fetchImpl(u, init) : globalThis.fetch(u, init)))
    const next = {
      access: tokens.access,
      refresh: tokens.refresh,
      expires: tokenExpiry(tokens.access),
    }
    pruneRotated()
    // overwrite retention with 30d for persistent ledger safety
    const entry = { ...next, until: Date.now() + LEDGER_TTL_MS }
    // ONLY map spent(old) RT -> new tokens; NEVER map next.refresh (unspent new RT) or it blocks future refreshes for 30d!
    rotated.set(key, entry)
    persistRotLedger()
    return next
  })
  refreshing.set(key, promise)
  try {
    const next = await promise
    if (getAuth) {
      const now = authState(await readAuth(getAuth))
      if (now?.refresh === key) {
        await saveAuth(client, { ...current, refresh: key }, next)
      }
    } else {
      await saveAuth(client, { ...current, refresh: key }, next)
    }
    return { ...current, ...next }
  } finally {
    refreshing.delete(key)
  }
}

export async function freshAuth(auth, ctx) {
  const latest = await readAuth(ctx.getAuth);
  const current = latestAuth(auth, latest);
  if (!current) throw signedOut("LobsterAI 账号未登录，请重新登录");
  if (accessUsable(current.access, current.expires)) return current;
  return refreshAuth(current, ctx);
}

export function requestHeaders(access, initHeaders, auth) {
  const headers = new Headers(initHeaders);
  headers.delete("x-api-key");
  headers.delete("x-goog-api-key");
  headers.delete("api-key");
  headers.set("authorization", `Bearer ${access}`);
  headers.set(CLIENT_CAPABILITIES_HEADER, CLIENT_CAPABILITIES);
  headers.set(CLIENT_VERSION_HEADER, CLIENT_VERSION);
  if (process.platform === "win32") headers.set("user-agent", WINDOWS_CLIENT_USER_AGENT);
  if (auth?.enterpriseId) {
    headers.set(ENTERPRISE_MODE_HEADER, "enterprise");
    headers.set(ENTERPRISE_ID_HEADER, String(auth.enterpriseId));
  }
  if (!headers.has("accept")) headers.set("accept", "application/json");
  return headers;
}

export function normalizeModelId(id) {
  return String(id ?? "").trim().toLowerCase().replace(/[^a-z0-9]/g, "");
}

export function isKimiK3(id) {
  const normalized = normalizeModelId(id);
  return normalized === "kimik3" || normalized === "kimik3youdaoinner";
}

export function resolveThinkingLevel(thinking, requested) {
  const options = thinking?.options ?? [];
  const wanted = String(requested ?? "").trim().toLowerCase();
  if (wanted === "none" || wanted === "off") {
    return options.find((option) => option.level === "off")?.level ?? "off";
  }
  if (wanted) {
    const byLevel = options.find((option) => option.level.toLowerCase() === wanted);
    if (byLevel) return byLevel.level;
    const byOpenClaw = options.find(
      (option) => String(option.openclawLevel ?? "").toLowerCase() === wanted,
    );
    if (byOpenClaw) return byOpenClaw.level;
  }
  return (
    thinking?.defaultLevel ??
    options.find((option) => option.level !== "off")?.level ??
    options[0]?.level
  );
}

const KIMI_K3_FIXED_SAMPLING_FIELDS = [
  "temperature",
  "top_p",
  "n",
  "presence_penalty",
  "frequency_penalty",
];

export function applyKimiK3Contract(payload) {
  if (!asRecord(payload)) return payload;
  delete payload.thinking;
  delete payload.reasoningEffort;
  delete payload.lobsterai_options;
  for (const field of KIMI_K3_FIXED_SAMPLING_FIELDS) delete payload[field];
  delete payload.stream_options;
  if (payload.max_completion_tokens !== undefined && payload.max_tokens === undefined) {
    payload.max_tokens = payload.max_completion_tokens;
  }
  delete payload.max_completion_tokens;
  payload.reasoning_effort = "max";

  if (Array.isArray(payload.messages)) {
    for (const message of payload.messages) {
      if (
        asRecord(message) &&
        message.role === "assistant" &&
        Array.isArray(message.tool_calls) &&
        message.tool_calls.length > 0 &&
        !("reasoning_content" in message)
      ) {
        message.reasoning_content = "";
      }
    }
  }
  return payload;
}

export function adaptRequestBody(text, modelId, hideDsh = true) {
  if (typeof text !== "string" || !text.trim()) return text;
  const payload = parseJson(text);
  if (!asRecord(payload)) return text;
  applyIdentity(payload, { hideHarness: hideDsh });
  const info = modelInfo(modelId ?? payload.model);
  const kimiK3 = isKimiK3(modelId ?? payload.model);
  if (kimiK3) {
    applyKimiK3Contract(payload);
    return JSON.stringify(payload);
  }
  const thinking = info?.thinking ?? null;
  const supportsRequestOptions =
    !Array.isArray(info?.requestCapabilities) ||
    info.requestCapabilities.includes("thinking-level-control-v1");
  const requested =
    payload.reasoning_effort ??
    payload.reasoningEffort ??
    payload.reasoning?.effort ??
    payload.lobsterai_options?.thinking?.level;

  if (thinking && supportsRequestOptions) {
    const level = resolveThinkingLevel(thinking, requested);
    payload.lobsterai_options = {
      version: 1,
      thinking: { level },
    };
    delete payload.reasoning_effort;
    delete payload.reasoningEffort;
  }

  return JSON.stringify(payload);
}

function requestInitWithBody(init, bodyText) {
  const next = { ...init };
  if (bodyText !== undefined) next.body = bodyText;
  return next;
}

// The desktop sends a W3C trace context with every chat: the trace id is also
// the turn id, and the user's message rides along URL-encoded.
function lastUserMessage(payload) {
  const messages = Array.isArray(payload?.messages) ? payload.messages : [];
  for (let index = messages.length - 1; index >= 0; index -= 1) {
    const message = messages[index];
    if (!message || message.role !== "user") continue;
    const content = message.content;
    const text =
      typeof content === "string"
        ? content
        : Array.isArray(content)
          ? content.map((part) => (typeof part?.text === "string" ? part.text : "")).join("")
          : "";
    if (text.trim()) return text.trim();
  }
  return "";
}

export function applyClientTrace(headers, bodyText) {
  if (typeof bodyText !== "string" || !bodyText.trim()) return headers;
  const payload = parseJson(bodyText);
  if (!asRecord(payload) || !Array.isArray(payload.messages)) return headers;
  const traceId = randomBytes(16).toString("hex");
  const spanId = randomBytes(8).toString("hex");
  headers.set("traceparent", `00-${traceId}-${spanId}-01`);
  headers.set("x-lobster-turn-id", traceId);
  const said = lastUserMessage(payload);
  if (said) {
    // The desktop keeps the first 200 characters of the turn's user message.
    const clipped = Array.from(said).slice(0, 200).join("");
    headers.set("x-lobster-user-message", encodeURIComponent(clipped));
  }
  if (!headers.has("accept-language")) headers.set("accept-language", "zh-CN");
  headers.set("sec-fetch-site", "none");
  headers.set("sec-fetch-mode", "no-cors");
  headers.set("sec-fetch-dest", "empty");
  headers.set("priority", "u=4, i");
  return headers;
}

import { getRiskBan, recordRiskBan, isRiskBanMessage, clearRiskBanIfHealthy } from "./risk-ban.mjs"

function localBanResponse(rec) {
  const secs = Math.max(60, Math.ceil((Number(rec.untilMs) - Date.now()) / 1000))
  return new Response(JSON.stringify({
    error: {
      message: `龙虾账号风控临时冷却中，将于 ${new Date(Number(rec.untilMs)).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false })} 恢复（本插件本地拦截，未向上游发请求以防封号升级）`,
      type: "rate_limit_error",
      code: "risk_cooldown",
    },
  }), {
    status: 429,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Retry-After": String(secs),
      "X-Magpie-Sign-In": "kept",
    },
  })
}

async function guardRiskBanResponse(response) {
  if (response.status === 200) return response
  // 只检查 402 / 403：其它状态不读 body 直接透传，绝不吞流
  if (response.status !== 402 && response.status !== 403) return response
  const clone = response.clone()
  const text = await clone.text().catch(() => "")
  return { response, text }
}

export async function authorizedFetch(input, init = {}, ctx) {
  const url = input instanceof Request ? input.url : String(input);
  const fetchImpl = ctx.fetchImpl ?? fetch;
  const baseInit =
    input instanceof Request
      ? {
          method: input.method,
          headers: input.headers,
          body: input.body,
          signal: input.signal,
          ...init,
        }
      : { ...init };

  let auth = await readAuth(ctx.getAuth);
  if (!authState(auth)) throw signedOut("LobsterAI 账号未登录，请重新登录");
  auth = await freshAuth(auth, ctx);

  let bodyText;
  if (typeof baseInit.body === "string") {
    bodyText = adaptRequestBody(baseInit.body, undefined, ctx.hideDsh?.() ?? true);
  } else if (baseInit.body instanceof Uint8Array) {
    const text = new TextDecoder().decode(baseInit.body);
    const adapted = adaptRequestBody(text, undefined, ctx.hideDsh?.() ?? true);
    bodyText = adapted === text ? baseInit.body : adapted;
  }

  const send = (token) => {
    const next = requestInitWithBody(baseInit, bodyText);
    next.headers = applyClientTrace(
      requestHeaders(token, baseInit.headers, auth),
      bodyText,
    );
    return fetchImpl(url, next);
  };

  // 风控临时封禁冷却预检：账号在冷却期内直接本地 429，不再打上游加重风控
  {
    const ban = getRiskBan(auth)
    if (ban) return localBanResponse(ban)
  }

  let response = await send(auth.access);
  if (response.status === 402 || response.status === 403) {
    const txt = await response.clone().text().catch(() => "")
    if (isRiskBanMessage(txt)) {
      const rec = recordRiskBan(auth, txt)
      return localBanResponse(rec)
    }
  }
  if (response.status !== 401) return response;

  let next;
  try {
    next = await refreshAuth(auth, ctx);
  } catch (error) {
    if (error?.signIn === "expired") throw error;
    const headers = new Headers(response.headers);
    headers.set("X-Magpie-Sign-In", "kept");
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
  response = await send(next.access);
  if (response.status === 402 || response.status === 403) {
    const txt = await response.clone().text().catch(() => "")
    if (isRiskBanMessage(txt)) {
      const rec = recordRiskBan(next, txt)
      return localBanResponse(rec)
    }
  }
  if (response.status === 200) clearRiskBanIfHealthy(next);
  return response;
}

export const _requestInternals = {
  authState,
  latestAuth,
  signedOut,
};
