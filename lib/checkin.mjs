import { randomUUID } from "node:crypto";

import { CLIENT_VERSION, KEYFROM, SERVER_BASE } from "./constants.mjs";
import { authorizedFetch } from "./request.mjs";
import { firstString, parseJson } from "./util.mjs";

const SLOT_PATH = "/api/client-activities/slot";
const PLACEMENT = "desktop_sidebar";
// ActivityContainerApiVersion.NativeDailyCheckInV1 in the LobsterAI client.
const CONTAINER_API_VERSION = 2;
const DAILY_CHECK_IN = "daily_check_in";
const CHECK_IN_ACTION = "check_in";
// Official netease-youdao/lobsterai src/shared/activity/constants.ts:
// ActivityPlacement.DesktopStartupModal + ActivityType.OneTimeCreditReward +
// ActivityContainerApiVersion.NativeStartupCreditV1 + OneTimeCreditAction.Claim.
const STARTUP_PLACEMENT = "desktop_startup_modal";
const STARTUP_CONTAINER_API_VERSION = 3;
const ONE_TIME_CREDIT = "one_time_credit_reward";
const STARTUP_CLAIM_ACTION = "claim";
const FALLBACK_TIMEZONE = "Asia/Shanghai";

// ActivityServerErrorCode in the LobsterAI client.
const ERROR_CODE = {
  notActive: 51101,
  loginRequired: 51102,
  alreadyClaimed: 51104,
  revisionMismatch: 51106,
};

function currentPlatform() {
  const value = typeof process !== "undefined" ? process.platform : "";
  return firstString(value) || "unknown";
}

function activityUrl(path, params = {}) {
  const url = new URL(`${SERVER_BASE}${path}`);
  url.searchParams.set("keyfrom", KEYFROM);
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    url.searchParams.set(key, String(value));
  }
  return url.toString();
}

function numberOrUndefined(value) {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? number : undefined;
}

function idempotencyKey() {
  try {
    return randomUUID();
  } catch {
    return `magpie-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  }
}

/**
 * The instant the vendor's day turns, as RFC 3339. LobsterAI's activity reports
 * its own timezone; the daily reward is granted per local calendar day.
 */
export function nextLocalMidnight(timezone = FALLBACK_TIMEZONE, now = Date.now()) {
  const zone = firstString(timezone) || FALLBACK_TIMEZONE;
  const date = new Date(now);
  try {
    const dayParts = new Intl.DateTimeFormat("en-CA", {
      timeZone: zone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    })
      .formatToParts(date)
      .filter((part) => part.type !== "literal");
    const parts = Object.fromEntries(dayParts.map((part) => [part.type, part.value]));
    const zoneName =
      new Intl.DateTimeFormat("en-US", { timeZone: zone, timeZoneName: "longOffset" })
        .formatToParts(date)
        .find((part) => part.type === "timeZoneName")?.value ?? "";
    const match = /GMT([+-])(\d{1,2}):(\d{2})/.exec(zoneName);
    const offsetMinutes = match
      ? (match[1] === "-" ? -1 : 1) * (Number(match[2]) * 60 + Number(match[3]))
      : 0;
    const localMidnight =
      Date.UTC(Number(parts.year), Number(parts.month) - 1, Number(parts.day) + 1) -
      offsetMinutes * 60_000;
    if (Number.isFinite(localMidnight)) return new Date(localMidnight).toISOString();
  } catch {
    // An unknown zone falls through to plain UTC midnight.
  }
  return new Date(
    Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() + 1),
  ).toISOString();
}

function apiData(body, fallback) {
  if (!body || body.code !== 0 || body.data === undefined) {
    const msg = firstString(body?.message, fallback);
    // local patch: magpie-plugin-lobsterai v1 (slot-exact saveAuth + cross-proc lock + rotated ledger + ban guard)
    if (Number(body?.code) === 40302 || /已被禁用|停止提供服务|账号.*封禁|account.*banned/i.test(String(msg))) {
      throw Object.assign(new Error(`LobsterAI 账号已被上游限制/停服（${msg}），不再自动重试`), { signIn: "expired", code: body?.code, banned: true });
    }
    const error = new Error(msg);
    if (body?.code !== undefined) error.code = body.code;
    throw error;
  }
  return body.data;
}

async function callActivity(ctx, url, init) {
  const response = await authorizedFetch(url, init, ctx);
  const body = parseJson(await response.text());
  const kept = response.headers.get("X-Magpie-Sign-In") === "kept";
  const msg = firstString(body?.message, "");
  // Only a real 401 (or explicit upstream auth-expired code) is sign-in expiry.
  // 403 from WAF / slider / risk control is NEVER an expired sign-in.
  const wafOrCaptcha = response.status === 403 || /滑块|人机验证|安全验证|aliyun_waf|captcha|访问过于频繁/i.test(msg);
  if (!kept && !wafOrCaptcha && (response.status === 401 || Number(body?.code) === 40100 || Number(body?.code) === 40101)) {
    throw Object.assign(
      new Error(firstString(body?.message, "LobsterAI 登录已过期，请重新登录")),
      { signIn: "expired", status: response.status },
    );
  }
  if (!response.ok) {
    const error = new Error(
      firstString(body?.message, `LobsterAI 签到请求失败（HTTP ${response.status}）`),
    );
    if (body?.code !== undefined) error.code = body.code;
    error.status = response.status;
    const ra = Number(response.headers.get("retry-after"));
    if (Number.isFinite(ra) && ra > 0) error.retryAfter = ra;
    throw error;
  }
  return body;
}

function doneOutcome(context) {
  const state = context?.state ?? {};
  const credit = numberOrUndefined(state.claimedCredits ?? state.rewardCredits);
  const streak = numberOrUndefined(state.claimedDays);
  return {
    outcome: "done",
    ...(credit ? { credit } : {}),
    ...(streak ? { streak } : {}),
    message: "今天已经签到过了",
    until: nextLocalMidnight(state.timezone),
  };
}

function claimedOutcome(data, context) {
  const result = data?.result ?? {};
  const state = data?.context?.state ?? context?.state ?? {};
  const credit = numberOrUndefined(result.creditsGranted ?? state.claimedCredits);
  const streak = numberOrUndefined(result.claimedDays ?? state.claimedDays);
  return {
    outcome: "claimed",
    ...(credit ? { credit } : {}),
    ...(streak ? { streak } : {}),
    message: `已签到${credit ? ` +${credit}` : ""}${streak ? ` · 连续 ${streak} 天` : ""}`,
    until: nextLocalMidnight(state.timezone),
  };
}

function statusFromContext(context) {
  const state = context?.state ?? {};
  if (context?.lifecycleState && context.lifecycleState !== "active") {
    return {
      outcome: "inactive",
      message: "签到活动不在进行中",
      until: nextLocalMidnight(state.timezone),
    };
  }
  if (context?.loginRequired && context?.authenticated === false) {
    throw Object.assign(new Error("LobsterAI 登录已过期，请重新登录"), {
      signIn: "expired",
    });
  }
  if (state.claimedToday || state.completed) return doneOutcome(context);
  return null;
}

async function readContext(ctx, activityCode, configRevision) {
  const body = await callActivity(
    ctx,
    activityUrl(`/api/client-activities/${encodeURIComponent(activityCode)}/context`, {
      configRevision,
    }),
    { method: "GET", headers: { accept: "application/json" } },
  );
  return apiData(body, "LobsterAI 签到状态读取失败");
}

async function submitCheckIn(ctx, activityCode, context, revision, actionId = CHECK_IN_ACTION) {
  const body = await callActivity(
    ctx,
    activityUrl(
      `/api/client-activities/${encodeURIComponent(activityCode)}/actions/${encodeURIComponent(actionId)}`,
    ),
    {
      method: "POST",
      headers: { accept: "application/json", "content-type": "application/json" },
      body: JSON.stringify({
        configRevision: Number(context?.configRevision ?? revision) || 0,
        idempotencyKey: idempotencyKey(),
        payload: {},
      }),
    },
  );
  return apiData(body, "LobsterAI 签到失败");
}

/**
 * One-time startup / newcomer credit reward (official `desktop_startup_modal`
 * placement, `one_time_credit_reward` activityType, `claim` action).
 * Never throws into the daily check-in: any failure returns a non-fatal summary
 * so the daily check-in result stands and is never re-claimed.
 */
async function claimStartupCredit(ctx) {
  try {
    const slot = apiData(
      await callActivity(
        ctx,
        activityUrl(SLOT_PATH, {
          placement: STARTUP_PLACEMENT,
          clientVersion: CLIENT_VERSION,
          containerApiVersion: STARTUP_CONTAINER_API_VERSION,
          platform: currentPlatform(),
        }),
        { method: "GET", headers: { accept: "application/json" } },
      ),
      "新手积分活动读取失败",
    );
    const activity = slot?.activity;
    if (slot?.slotState !== "available" || !activity) {
      return { status: "none", message: "暂无一次性/新手积分活动" };
    }
    if (activity.activityType !== ONE_TIME_CREDIT) {
      return { status: "none", message: "" };
    }
    const activityCode = firstString(activity.activityCode);
    if (!activityCode) return { status: "none", message: "" };
    const revision = Number(activity.configRevision) || 0;
    const context = await readContext(ctx, activityCode, revision);
    const state = context?.state ?? {};
    if (state.claimed) {
      return { status: "done", credit: numberOrUndefined(state.rewardCredits), message: "新手积分已领过" };
    }
    if (!state.claimable || (Array.isArray(context?.actions) && !context.actions.includes(STARTUP_CLAIM_ACTION))) {
      return { status: "inactive", message: "新手积分当前不可领取" };
    }
    const doClaim = async (ctxNow) => {
      const data = await submitCheckIn(ctxNow, activityCode, context, revision, STARTUP_CLAIM_ACTION);
      const granted = numberOrUndefined(data?.result?.creditsGranted ?? state.rewardCredits);
      return { status: "claimed", credit: granted, message: `新手/启动积分领取成功${granted ? ` +${granted}` : ""}` };
    };
    try {
      return await doClaim(ctx);
    } catch (error) {
      if (error?.code === ERROR_CODE.alreadyClaimed) {
        return { status: "done", credit: numberOrUndefined(state.rewardCredits), message: "新手积分已领过" };
      }
      if (error?.code === ERROR_CODE.revisionMismatch) {
        const latest = await readContext(ctx, activityCode, revision);
        if (latest?.state?.claimed) return { status: "done", message: "新手积分已领过" };
        return await doClaim(ctx);
      }
      throw error;
    }
  } catch (error) {
    const msg = String(error?.message ?? error).slice(0, 120);
    return { status: "failed", message: msg };
  }
}

/**
 * Claims LobsterAI's daily check-in reward for the signed-in account.
 * Returns magpie's checkin contract: {outcome, credit?, streak?, message?, until?}.
 */
export async function claimDailyCheckIn(ctx) {
  const slot = apiData(
    await callActivity(
      ctx,
      activityUrl(SLOT_PATH, {
        placement: PLACEMENT,
        clientVersion: CLIENT_VERSION,
        containerApiVersion: CONTAINER_API_VERSION,
        platform: currentPlatform(),
      }),
      { method: "GET", headers: { accept: "application/json" } },
    ),
    "LobsterAI 签到活动读取失败",
  );

  const activity = slot?.activity;
  // Startup credit runs alongside daily check-in; its outcome is reported when
  // it actually claims credit (and daily check-in is already settled/inactive),
  // otherwise noted in the daily message without affecting retry timing.
  const daily = await (async () => {
  if (slot?.slotState !== "available" || !activity) {
    return { outcome: "inactive", message: "今天没有可领取的签到活动", until: nextLocalMidnight() };
  }
  if (activity.activityType && activity.activityType !== DAILY_CHECK_IN) {
    return { outcome: "inactive", message: "当前活动不是每日签到", until: nextLocalMidnight() };
  }
  const activityCode = firstString(activity.activityCode);
  if (!activityCode) {
    return { outcome: "inactive", message: "签到活动缺少 activityCode", until: nextLocalMidnight() };
  }
  const revision = Number(activity.configRevision) || 0;

  const context = await readContext(ctx, activityCode, revision);
  const early = statusFromContext(context);
  if (early) return early;

  try {
    return claimedOutcome(await submitCheckIn(ctx, activityCode, context, revision), context);
  } catch (error) {
    if (error?.code === ERROR_CODE.alreadyClaimed) {
      const latest = await readContext(ctx, activityCode, revision).catch(() => context);
      return doneOutcome(latest);
    }
    if (error?.code === ERROR_CODE.revisionMismatch) {
      const latest = await readContext(ctx, activityCode, revision);
      const again = statusFromContext(latest);
      if (again) return again;
      return claimedOutcome(await submitCheckIn(ctx, activityCode, latest, revision), latest);
    }
    if (error?.code === ERROR_CODE.notActive) {
      return { outcome: "inactive", message: "签到活动当前不可用", until: nextLocalMidnight(context?.state?.timezone) };
    }
    if (error?.code === ERROR_CODE.loginRequired) {
      throw Object.assign(new Error("LobsterAI 登录已过期，请重新登录"), {
        signIn: "expired",
      });
    }
    throw error;
  }
  })();

  const startup = await claimStartupCredit(ctx);
  if (startup.status === "claimed" && daily.outcome !== "claimed") {
    return {
      outcome: "claimed",
      ...(startup.credit ? { credit: startup.credit } : {}),
      message: `${daily.message || "今日签到已处理"}；${startup.message}`,
      until: nextLocalMidnight(),
    };
  }
  if (startup.status === "claimed" || startup.status === "done" || startup.status === "failed") {
    const suffix = startup.status === "failed" ? `新手积分暂未领到（不影响每日签到，明日再试：${startup.message}）` : startup.message;
    return {
      ...daily,
      message: `${daily.message}${suffix ? `；${suffix}` : ""}`.slice(0, 280),
      until: daily.until ?? nextLocalMidnight(),
    };
  }
  return { ...daily, until: daily.until ?? nextLocalMidnight() };
}

export const _checkinInternals = {
  CHECK_IN_ACTION,
  ERROR_CODE,
  PLACEMENT,
  SLOT_PATH,
  STARTUP_PLACEMENT,
  STARTUP_CONTAINER_API_VERSION,
  ONE_TIME_CREDIT,
  STARTUP_CLAIM_ACTION,
  activityUrl,
};
