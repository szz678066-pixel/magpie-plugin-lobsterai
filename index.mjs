import { launchChromeWindow, openPersistentChrome } from "./lib/chrome-login.mjs";
import {
  KEYFROM,
  LOGIN_TIMEOUT_MS,
  MAX_CONCURRENCY,
  MAX_SESSION_HEADER_LENGTH,
  NPM,
  PROXY_BASE,
  PROVIDER,
  PROVIDER_NAME,
  REFRESH_LEAD_MS,
  SERVER_BASE,
} from "./lib/constants.mjs";
import {
  accountFromAccess,
  beginBrowserLogin,
  beginManualBrowserLogin,
  enterpriseFromPayload,
  exchangeCode,
  parseCallbackInput,
  refreshTokens,
  tokenExpiry,
} from "./lib/auth.mjs";
import {
  infoFromServerModel,
  magpieModel,
  modelInfo,
  rememberServerModels,
  staticConfigModels,
} from "./lib/catalog.mjs";
import { createHash as __lbCreateHash } from "node:crypto";
import { getRiskBan } from "./lib/risk-ban.mjs"
import { authorizedFetch, requestHeaders } from "./lib/request.mjs";
import { claimDailyCheckIn, nextLocalMidnight } from "./lib/checkin.mjs";
import { isExpiredCode, normalizeQuota } from "./lib/usage.mjs";
import { firstString, parseJson } from "./lib/util.mjs";

const MODELS_PATH = "/api/models/available";
const QUOTA_PATH = "/api/user/quota";
const PROFILE_PATH = "/api/user/profile-summary";
const VIRTUAL_MODELS = new Set(["yd-fast", "yd-ultra"]);

function withQuery(path) {
  const url = new URL(`${SERVER_BASE}${path}`);
  url.searchParams.set("keyfrom", KEYFROM);
  return url.toString();
}

function sessionHeader(value) {
  const raw = firstString(value);
  if (!raw) return "";
  const safePrefix = raw.replace(/[^a-zA-Z0-9_.:-]/g, "_");
  if (safePrefix === raw && raw.length <= MAX_SESSION_HEADER_LENGTH && !/^magpie-[0-9a-f]{24}$/.test(raw)) return raw;
  if (/^magpie-[0-9a-f]{24}$/.test(raw)) return "";
  const suffix = __lbCreateHash("sha256").update(raw).digest("hex").slice(0, 16);
  return `${safePrefix.slice(0, Math.max(0, MAX_SESSION_HEADER_LENGTH - suffix.length - 1))}_${suffix}`;
}

async function responseJson(response) {
  return parseJson(await response.text());
}

// Campaign credits (daily check-in, new-user gift) live in profile-summary's
// creditItems; /api/user/quota only carries the plan's own pool.
async function readCreditProfile(ctx) {
  try {
    const response = await authorizedFetch(
      withQuery(PROFILE_PATH),
      { method: "GET", headers: { accept: "application/json" } },
      ctx,
    );
    const body = await responseJson(response);
    if (!response.ok || !body || body.code !== 0 || !body.data) return null;
    return body.data;
  } catch {
    return null;
  }
}

function authFailure(message) {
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

function accountLabel(account, enterprise) {
  if (!enterprise?.enterpriseId) return account.accountId;
  return `${account.accountId} · ${enterprise.enterpriseName || enterprise.enterpriseId}`;
}

function authResultFromExchange(data) {
  const account = accountFromAccess(data.access, data.user);
  const enterprise =
    data.enterprise ??
    (account.enterpriseId
      ? { enterpriseId: account.enterpriseId, accountMode: "enterprise" }
      : null);
  return {
    type: "success",
    access: data.access,
    refresh: data.refresh,
    expires: account.expires || tokenExpiry(data.access),
    accountId: accountLabel(account, enterprise),
    ...(account.uid ? { uid: account.uid } : {}),
    ...(account.email ? { email: account.email } : {}),
    ...(account.name ? { name: account.name } : {}),
    ...(enterprise ?? {}),
    quota: data.quota,
  };
}

async function validatePastedTokens(access, refresh) {
  let nextAccess = access;
  let nextRefresh = refresh;
  let modelResponse = await fetch(withQuery(MODELS_PATH), {
    headers: requestHeaders(nextAccess),
    signal: AbortSignal.timeout(30_000),
  });
  if (modelResponse.status === 401 && nextRefresh) {
    const rotated = await refreshTokens(nextRefresh);
    nextAccess = rotated.access;
    nextRefresh = rotated.refresh;
    modelResponse = await fetch(withQuery(MODELS_PATH), {
      headers: requestHeaders(nextAccess),
      signal: AbortSignal.timeout(30_000),
    });
  }
  const body = await responseJson(modelResponse);
  if (!modelResponse.ok || !body || body.code !== 0) {
    throw new Error(
      firstString(body?.message, `LobsterAI Token 验证失败（HTTP ${modelResponse.status}）`),
    );
  }
  let profile = null;
  try {
    const profileResponse = await fetch(withQuery(PROFILE_PATH), {
      headers: requestHeaders(nextAccess),
      signal: AbortSignal.timeout(15_000),
    });
    if (profileResponse.ok) {
      const profileBody = await responseJson(profileResponse);
      if (profileBody?.code === 0) profile = profileBody.data ?? null;
    }
  } catch {
    // The account can still be used without the optional profile read.
  }
  const account = accountFromAccess(
    nextAccess,
    profile && typeof profile === "object" && profile.user && typeof profile.user === "object"
      ? profile.user
      : {},
  );
  const enterprise =
    enterpriseFromPayload(profile) ??
    (account.enterpriseId
      ? { enterpriseId: account.enterpriseId, accountMode: "enterprise" }
      : null);
  return {
    type: "success",
    access: nextAccess,
    refresh: nextRefresh,
    expires: account.expires || tokenExpiry(nextAccess),
    accountId: accountLabel(account, enterprise),
    ...(account.uid ? { uid: account.uid } : {}),
    ...(account.email ? { email: account.email } : {}),
    ...(account.name ? { name: account.name } : {}),
    ...(enterprise ?? {}),
  };
}

export async function LobsterAIAuthPlugin({ client, magpie } = {}) {
  return {
    config: async (cfg) => {
      cfg.provider ??= {};
      const was = cfg.provider[PROVIDER] ?? {};
      cfg.provider[PROVIDER] = {
        name: PROVIDER_NAME,
        npm: NPM,
        api: PROXY_BASE,
        ...was,
        models: {
          ...staticConfigModels(),
          ...(was.models ?? {}),
        },
      };
    },

    auth: {
      provider: PROVIDER,
      icon: "https://raw.githubusercontent.com/netease-youdao/LobsterAI/main/public/logo.png",
      maxConcurrency: MAX_CONCURRENCY,
      refreshLead: REFRESH_LEAD_MS,
      rotating: true,

      options: [{
        key: "hide_dsh",
        label: "Hide DeepSeek Harness's name",
        description: "Remove DeepSeek Harness names from system instructions and tool descriptions. This does not prevent account restrictions.",
        default: true,
        labels: { zh: "隐去 DeepSeek Harness 的名字" },
        descriptions: { zh: "从系统指令和工具描述中隐去 DeepSeek Harness 名称；不能保证避免账号受限。" },
      }],

      methods: [
        {
          type: "oauth",
          label: "LobsterAI 账号（浏览器登录）",
          async authorize(_inputs, { signal } = {}) {
            try {
              // isolated-chrome-login v1: 自启独立 Google Chrome（绝不交宿主默认浏览器 Edge）
              const flow = await beginBrowserLogin({ signal });
              const win = await launchChromeWindow({ startUrl: flow.url, namespace: "lobsterai-login" });
              signal?.addEventListener?.("abort", () => win.close(), { once: true });
              return {
                url: "",
                opened: true,
                instructions: "已为你打开独立的 Google Chrome 窗口，请在其中登录 LobsterAI（不使用默认浏览器/Edge），完成后自动导入。",
                method: "auto",
                async callback(_code, callbackOptions = {}) {
                  try {
                    const code = await flow.waitForCode(callbackOptions.signal);
                    const data = await exchangeCode(code);
                    return authResultFromExchange(data);
                  } catch (error) {
                    return {
                      type: "failed",
                      error: error instanceof Error ? error.message : String(error),
                    };
                  } finally {
                    await win.close();
                    await flow.close();
                  }
                },
              };
            } catch (error) {
              return {
                type: "failed",
                error: error instanceof Error ? error.message : String(error),
              };
            }
          },
        },
        {
          type: "oauth",
          label: "LobsterAI 账号（粘贴回调地址）",
          labels: { en: "LobsterAI Account (Paste Callback URL)" },
          async authorize(_inputs, { signal } = {}) {
            try {
              const flow = await beginManualBrowserLogin({ signal });
              return {
                url: flow.url,
                instructions:
                  "请在浏览器中完成 LobsterAI 登录；跳转后若页面无法访问（如服务器或 Docker 环境），请复制浏览器地址栏的完整回调地址（或其中的 code）粘贴到下方。",
                method: "code",
                async callback(input) {
                  try {
                    const code = parseCallbackInput(input, flow.state);
                    const data = await exchangeCode(code);
                    return authResultFromExchange(data);
                  } catch (error) {
                    return {
                      type: "failed",
                      error: error instanceof Error ? error.message : String(error),
                    };
                  }
                },
              };
            } catch (error) {
              return {
                type: "failed",
                error: error instanceof Error ? error.message : String(error),
              };
            }
          },
        },
        {
          type: "oauth",
          label: "LobsterAI Token（高级）",
          prompts: [
            {
              type: "password",
              key: "access",
              message: "Access Token",
              placeholder: "eyJ...",
              validate: (value) => (firstString(value) ? undefined : "请输入 Access Token"),
            },
            {
              type: "password",
              key: "refresh",
              message: "Refresh Token（可选）",
              placeholder: "没有可留空",
            },
          ],
          async authorize(inputs = {}) {
            const access = firstString(inputs.access);
            const refresh = firstString(inputs.refresh);
            if (!access) {
              return { type: "failed", error: "请输入 Access Token" };
            }
            let validated;
            try {
              validated = await validatePastedTokens(access, refresh);
            } catch (error) {
              return {
                type: "failed",
                error: error instanceof Error ? error.message : String(error),
              };
            }
            return {
              url: "",
              instructions: "Token 已验证，确认后完成登录。",
              method: "auto",
              async callback() {
                return validated;
              },
            };
          },
        },
      ],

      async loader(getAuth) {
        const auth = await readAuth(getAuth);
        if (!auth?.access && !auth?.refresh) return {};
        const ctx = { getAuth, client, fetchImpl: fetch, hideDsh: () => magpie?.option?.(PROVIDER, "hide_dsh") !== false };
        return {
          baseURL: PROXY_BASE,
          apiKey: "lobsterai",
          async fetch(input, init = {}) {
            const merged = new Headers(input instanceof Request ? input.headers : undefined);
            new Headers(init?.headers || {}).forEach((v, k) => merged.set(k, v));
            if (!merged.get("x-lobster-session-id")) {
              const hostSess = merged.get("x-magpie-session") || merged.get("x-session-id") || "";
              const sid = sessionHeader(hostSess) || sessionHeader(`anon-${crypto.randomUUID()}`);
              merged.set("x-lobster-session-id", sid);
            }
            return authorizedFetch(input, { ...init, headers: merged }, ctx);
          },
        };
      },

      async refresh(auth) {
        if (auth?.type !== "oauth" || !auth.refresh) return undefined;
        const next = await refreshTokens(auth.refresh);
        return {
          access: next.access,
          refresh: next.refresh,
          expires: tokenExpiry(next.access),
        };
      },

      // magpie's own hook: claims LobsterAI's daily check-in credits, once a day
      // per account while Settings › Usage › Plugins has it on.
      async checkin(getAuth) {
        const nextMidnight = () => Date.parse(nextLocalMidnight());
        const nextMorning = () => {
          // Give an actionable morning retry window (~6-12h) rather than hammering.
          const t = Date.now() + 6 * 3600_000;
          return Math.max(t, Math.min(nextMidnight(), t + 6 * 3600_000));
        };
        const auth = await readAuth(getAuth);
        const banC = getRiskBan(auth);
        if (banC) {
          const untilMs = Number(banC.untilMs);
          const whenText = new Date(untilMs).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false });
          return { outcome: "inactive", until: Math.min(untilMs, nextMorning()), signIn: "kept", message: `风控临时冷却中，预计 ${whenText} 恢复（已暂停请求保护账号）` };
        }
        if (!auth?.access && !auth?.refresh) {
          // Go checkin.go: expired sign-in must settle for the day (no 30m failed retry).
          return { outcome: "inactive", signIn: "expired", until: nextMidnight(), message: "LobsterAI 未登录或登录已失效，请重新登录" };
        }
        try {
          const result = await claimDailyCheckIn({ getAuth, client, fetchImpl: fetch });
          if (result && !result.until) result.until = nextMidnight();
          return result;
        } catch (error) {
          const msg = error instanceof Error ? error.message : String(error);
          const status = Number(error?.status ?? 0);
          // WAF / slider captcha: non-retrying outcome for the day (Go checkin.go waits on user),
          // with a non-empty until for the card and explicit kept sign-in so 403 never marks expired.
          if (/滑块|人机验证|安全验证|aliyun_waf|captcha|punish|验证失败/i.test(msg) || (status === 403 && !error?.signIn)) {
            return {
              outcome: "captcha",
              signIn: "kept",
              until: nextMorning(),
              message: `${msg.slice(0, 180)}（请在官方客户端完成滑块/安全验证后手动重试，今日不再自动重刷）`.slice(0, 280),
            };
          }
          // Concurrent slot/process renewal or local lock contention: hold 20 minutes with signIn kept.
          if (/锁|lock|renewing|in.?progress|concurrent|占用|EEXIST/i.test(msg) && status !== 401) {
            return {
              outcome: "failed",
              signIn: "kept",
              until: Date.now() + 20 * 60_000,
              message: `${msg.slice(0, 200)}（锁冲突退避 20 分钟后重试）`.slice(0, 280),
            };
          }
          if (status === 429 || Number(error?.code) === 429 || /429|过于频繁|请求频繁|too many requests|rate.?limit/i.test(msg)) {
            const ra = Number(error?.retryAfter);
            const backoffMs = Number.isFinite(ra) && ra > 0 ? Math.min(2 * 3600_000, Math.max(1800_000, ra * 1000)) : 3600_000;
            return { outcome: "failed", signIn: "kept", until: Date.now() + backoffMs, message: (msg + "（已延迟重试避免风控）").slice(0, 240) };
          }
          if (error?.signIn === "expired") {
            return {
              outcome: "inactive",
              signIn: "expired",
              until: nextMidnight(),
              message: `登录态已失效，请在账号页重新登录：${msg.slice(0, 180)}`,
            };
          }
          const backoffMs = status >= 500 || status === 0 ? 60 * 60_000 : 2 * 3600_000;
          return {
            outcome: "failed",
            signIn: "kept",
            until: Date.now() + backoffMs,
            message: msg.slice(0, 280),
          };
        }
      },

      async action(getAuth, _prov, { id } = {}) {
        if (id === "open_browser") {
          const auth = await readAuth(getAuth);
          const uid = auth?.uid || auth?.userId || auth?.metadata?.userId || auth?.refresh?.slice(-12) || "main";
          openPersistentChrome({ namespace: "lobsterai", uid, url: "https://lobsterai.youdao.com/" });
          return { message: "已打开该账号专属 Google Chrome 窗口" };
        }
        return { message: "未知操作" };
      },

      async usage(getAuth) {
        const auth = await readAuth(getAuth);
        const withActions = (obj) => ({ actions: [{ id: "open_browser", label: "打开独立谷歌浏览器" }], ...obj });
        const banU = getRiskBan(auth);
        if (banU) {
          const whenText = new Date(Number(banU.untilMs)).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false });
          return withActions({
            plan: "风控临时冷却中",
            windows: [{
              name: "风控冷却",
              aside: true,
              balance: 0,
              balanceText: `临时限制中，预计 ${whenText} 自动恢复`,
              display: `临时限制中，预计 ${whenText} 自动恢复`,
            }],
            signIn: "kept",
          });
        }
        if (!auth?.access && !auth?.refresh) {
          return withActions({ error: "LobsterAI 未登录", windows: [], signIn: "kept" });
        }
        try {
          const response = await authorizedFetch(
            withQuery(QUOTA_PATH),
            { method: "GET", headers: { accept: "application/json" } },
            { getAuth, client, fetchImpl: fetch },
          );
          const latest = await readAuth(getAuth);
          const renewed = Boolean(latest?.access && latest.access !== auth.access);
          const body = await responseJson(response);
          const kept = response.headers.get("X-Magpie-Sign-In") === "kept";
          const profile = await readCreditProfile({ getAuth, client, fetchImpl: fetch });
          if (!kept && (response.status === 401 || isExpiredCode(body?.code))) {
            return {
              error: firstString(body?.message, "LobsterAI 登录已过期，请重新登录"),
              windows: [],
              signIn: renewed ? "renewed" : "expired",
            };
          }
          if (!response.ok || !body || body.code !== 0 || !body.data) {
            return {
              error: firstString(body?.message, `LobsterAI 额度读取失败（HTTP ${response.status}）`),
              windows: [],
              signIn: renewed ? "renewed" : "kept",
            };
          }
          return withActions({
            ...normalizeQuota(body.data, latest ?? auth, profile),
            signIn: renewed ? "renewed" : "kept",
          });
        } catch (error) {
          return withActions({
            error: error instanceof Error ? error.message : String(error),
            windows: [],
            ...(error?.signIn === "expired" ? { signIn: "expired" } : { signIn: "kept" }),
          });
        }
      },
    },

    provider: {
      id: PROVIDER,
      async models(provider, { auth } = {}) {
        const have = provider?.models ?? {};
        const buildFallback = (markFb) => {
          const stat = staticConfigModels();
          const out = {};
          for (const id of new Set([...Object.keys(stat), ...Object.keys(have)])) {
            const info = modelInfo(id);
            const prior = { ...(stat[id] || {}), ...(have[id] || {}), id };
            if (info) {
              delete prior.rate;
              delete prior.free;
              out[id] = magpieModel(info, prior);
            } else {
              out[id] = prior;
            }
            const s = stat[id];
            if (s) {
              if (!(Number(out[id].rate) > 0) && Number(s.rate) > 0) out[id].rate = s.rate;
              if (out[id].free !== true && s.free === true) out[id].free = true;
            }
          }
          if (markFb) Object.defineProperty(out, Symbol.for("magpie.fellBack"), { value: true, configurable: true });
          return out;
        };
        if (!auth?.access && !auth?.refresh) return buildFallback(false);
        try {
          const response = await authorizedFetch(
            withQuery(MODELS_PATH),
            { method: "GET", headers: { accept: "application/json" } },
            { getAuth: async () => auth, client, fetchImpl: fetch },
          );
          const body = await responseJson(response);
          const kept = response.headers.get("X-Magpie-Sign-In") === "kept";
          if (!kept && (response.status === 401 || isExpiredCode(body?.code))) {
            throw authFailure(
              firstString(body?.message, "LobsterAI 登录已过期，请重新登录"),
            );
          }
          if (!response.ok || !body || body.code !== 0 || !Array.isArray(body.data)) {
            return buildFallback(true);
          }
          const accessible = body.data.filter(
            (model) =>
              model?.accessible !== false &&
              !VIRTUAL_MODELS.has(String(model?.modelId ?? model?.id ?? "")),
          );
          if (accessible.length === 0) return buildFallback(true);
          rememberServerModels(accessible);
          const out = {};
          for (const raw of accessible) {
            const info = infoFromServerModel(raw);
            if (!info) continue;
            out[info.id] = magpieModel(info, have[info.id]);
          }
          return Object.keys(out).length > 0 ? out : buildFallback(true);
        } catch (error) {
          if (error?.signIn === "expired") throw error;
          return buildFallback(true);
        }
      },
    },

    "chat.headers": async (input, output) => {
      const providerId = input?.model?.providerID ?? input?.provider?.info?.id;
      if (providerId !== PROVIDER && providerId !== `${PROVIDER}-plugin`) return;
      const id = sessionHeader(input?.sessionID);
      if (id) {
        output.headers ??= {};
        output.headers["x-lobster-session-id"] = id;
      }
    },
  };
}

export const _internal = {
  LOGIN_TIMEOUT_MS,
  MODELS_PATH,
  QUOTA_PATH,
  accountFromAccess,
  beginBrowserLogin,
  beginManualBrowserLogin,
  claimDailyCheckIn,
  exchangeCode,
  modelInfo,
  normalizeQuota,
  parseCallbackInput,
  parseJson,
  refreshTokens,
  sessionHeader,
  tokenExpiry,
  validatePastedTokens,
  withQuery,
};
