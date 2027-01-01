import { compactNumber, firstString, toIso } from "./util.mjs";

const PLAN_CN_MAP = {
  team: "团队版",
  enterprise: "企业版",
  pro: "专业版",
  professional: "专业版",
  standard: "标准版",
  plus: "进阶版",
  free: "免费版",
  basic: "基础版",
  starter: "入门版",
  trial: "试用版",
  vip: "会员版",
};

function translatePlanName(raw, fallback = "套餐") {
  const text = String(raw || "").trim();
  if (!text) return fallback;
  if (PLAN_CN_MAP[text.toLowerCase()]) return PLAN_CN_MAP[text.toLowerCase()];
  if (/[\u4e00-\u9fa5]/.test(text) && !/\bcredits?\b/i.test(text)) return text;
  const key = text.toLowerCase().replace(/\s+(plan|版)$/i, "").trim();
  if (PLAN_CN_MAP[key]) return PLAN_CN_MAP[key];
  return fallback;
}

function translateCreditLabel(raw, typeHint) {
  const text = String(raw || "").trim();
  const hint = String(typeHint || "").trim().toLowerCase();
  const map = [
    [/new[\s_-]*user|sign[\s_-]*up|welcome|regist|新手|新用户|注册赠送/i, "新手赠送积分"],
    [/daily[\s_-]*check|sign[\s_-]*in|login[\s_-]*bonus|签到|登录奖励|每日登录/i, "每日签到赠送积分"],
    [/startup|one[\s_-]*time/i, "一次性赠送积分"],
    [/monthly|month/i, "月度套餐积分"],
    [/daily/i, "每日赠送积分"],
    [/weekly/i, "每周赠送积分"],
    [/free/i, "免费赠送积分"],
    [/team/i, "团队套餐积分"],
    [/enterprise/i, "企业套餐积分"],
    [/pro\b|professional|standard|plan|package/i, "套餐积分"],
  ];
  // 已含中文且没有英文 credits 时保留中文标签
  if (text && /[\u4e00-\u9fa5]/.test(text) && !/\bcredits?\b/i.test(text)) {
    return text.replace(/积分/g, "积分");
  }
  if (/monthly/.test(hint)) return "月度套餐积分";
  if (/daily/.test(hint)) return "每日赠送积分";
  if (/free/.test(hint) || hint === "gift" || hint === "bonus") return "赠送积分";
  if (/check/.test(hint)) return "每日签到赠送积分";
  for (const [re, label] of map) {
    if (re.test(text) || (hint && re.test(hint))) return label;
  }
  return "活动赠送积分";
}

function windowFrom(name, usedValue, limitValue, unit = "积分", resetsAt) {
  const used = Number(usedValue);
  const limit = Number(limitValue);
  if (!Number.isFinite(limit) || limit <= 0) return null;
  const safeUsed = Number.isFinite(used) ? used : 0;
  const pct = Math.max(0, Math.min(100, Math.round((safeUsed / limit) * 1000) / 10));
  return {
    name,
    aside: true,
    used: pct,
    amount: safeUsed,
    limit,
    unit,
    display: `已用 ${compactNumber(safeUsed)} / 共 ${compactNumber(limit)} 积分`,
    ...(resetsAt ? { resetsAt } : {}),
  };
}

// LobsterAI grants campaign credits (the daily check-in, the new-user gift) as
// separate items: /api/user/quota only reports the plan's own pool, while
// /api/user/profile-summary lists every item and the total across them.
// LobsterAI writes its timestamps without a zone, in Beijing time.
function parseLobsterTime(value) {
  if (typeof value !== "string") return undefined;
  const text = value.trim();
  if (!text) return undefined;
  const zoned = /(Z|[+-]\d{2}:?\d{2})$/.test(text) ? text : `${text}+08:00`;
  const date = new Date(zoned);
  return Number.isNaN(date.getTime()) ? undefined : date;
}

function localDay(date) {
  if (!date) return undefined;
  try {
    const text = new Intl.DateTimeFormat("en-CA", {
      timeZone: "Asia/Shanghai",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).format(date);
    return text.slice(5);
  } catch {
    return undefined;
  }
}

// An item only says what is left, so it is a balance-shaped window: no used or
// limit, which would otherwise read as "0 used of <remaining>".
function creditItemWindow(item) {
  const credits = Number(item?.creditsRemaining);
  if (!Number.isFinite(credits) || credits <= 0) return null;
  const label = translateCreditLabel(firstString(item.label, item.labelEn), item.type);
  const expires = parseLobsterTime(item.expiresAt);
  const day = localDay(expires);
  const textLabel = day ? `${label}（${day} 到期）` : label;
  // 纯文字钱包行：用 balance + balanceText 明确显示「剩 X 积分」，不带 used/limit/amount 避免误画条
  return {
    name: label,
    balance: credits,
    unit: "积分",
    balanceText: day ? `剩余 ${compactNumber(credits)} 积分（${day} 到期）` : `剩余 ${compactNumber(credits)} 积分`,
    aside: true,
    display: `${textLabel}：剩余 ${compactNumber(credits)} 积分`,
    ...(expires ? { runsOutAt: expires.toISOString() } : {}),
  };
}

export function normalizeQuota(raw, auth = {}, profile = null) {
  const data = raw && typeof raw === "object" ? raw : {};
  const resetsAt = toIso(
    data.periodEndExclusive ??
      data.periodEnd ??
      data.nextResetAt ??
      data.resetAt ??
      data.expireAt,
  );
  const until = toIso(
    data.subscriptionEndAt ??
      data.subscriptionExpireAt ??
      data.periodEndExclusive ??
      data.expireAt,
  );
  const windows = [];

  const candidates = [
    ["团队套餐积分", data.limit, data.used],
    ["免费赠送积分", data.freeCreditsTotal, data.freeCreditsUsed],
    ["月度套餐积分", data.monthlyCreditsLimit, data.monthlyCreditsUsed],
    ["每日赠送积分", data.dailyCreditsLimit, data.dailyCreditsUsed],
    ["积分额度", data.creditsLimit, data.creditsUsed],
  ];
  for (const [name, limit, used] of candidates) {
    const window = windowFrom(name, used, limit, "积分", resetsAt);
    if (window) windows.push(window);
  }

  const items = Array.isArray(profile?.creditItems) ? profile.creditItems : [];
  const rawItemWindows = items.map(creditItemWindow).filter(Boolean);
  // 按名称合并：上游会把每日登录赠送拆成几十笔同名「每日登录奖励」小额批次，
  // 逐笔铺开会刷屏 30+ 行同名卡片。同名汇总成 1 条（余额相加，到期日汇总说明）。
  const byName = new Map();
  for (const w of rawItemWindows) {
    const name = String(w.name || "积分");
    const prev = byName.get(name);
    if (!prev) {
      byName.set(name, { ...w, count: 1, _balSum: Number(w.balance) || 0, _balText: w.balanceText });
    } else {
      prev.count += 1;
      prev._balSum += Number(w.balance) || 0;
    }
  }
  const itemWindows = Array.from(byName.values()).map((w) => {
    const n = w.count || 1;
    const label = n > 1 ? `${w.name}（${n} 笔）` : w.name;
    const bal = Math.round(w._balSum * 100) / 100;
    const txt = n > 1 ? `剩余 ${compactNumber(bal)} 积分（${n} 笔合计）` : (w._balText || `剩余 ${compactNumber(bal)} 积分`);
    return {
      name: label,
      balance: bal,
      unit: w.unit || "积分",
      balanceText: txt,
      aside: true,
      display: txt,
    };
  });
  const allWindows = itemWindows.length > 0 ? itemWindows : windows;

  const limit = allWindows[0]?.limit ?? 0;
  const used = allWindows[0]?.amount ?? 0;
  const profileTotal = Number(profile?.totalCreditsRemaining);
  const remaining =
    Number.isFinite(profileTotal) && profileTotal >= 0
      ? profileTotal
      : Number.isFinite(data.creditsRemaining) && data.creditsRemaining >= 0
        ? data.creditsRemaining
        : limit > 0
          ? Math.max(0, limit - used)
          : undefined;

  const rawPlan = firstString(data.planName, data.plan);
  const defaultByStatus = data.subscriptionStatus === "enterprise"
    ? "企业版"
    : data.subscriptionStatus === "active"
      ? "套餐用户"
      : "免费版";
  const plan = translatePlanName(rawPlan, defaultByStatus);
  return {
    plan,
    user: firstString(data.userName, data.user, auth.email, auth.accountId),
    until,
    windows: allWindows,
    ...(remaining !== undefined
      ? { balance: `总可用 ${compactNumber(remaining)} 积分（套餐与活动赠送合计）` }
      : { balance: "总可用积分暂未读到" }),
    signIn: "kept",
  };
}

export function isExpiredCode(code) {
  const value = Number(code);
  return value === 40100 || value === 40101;
}
