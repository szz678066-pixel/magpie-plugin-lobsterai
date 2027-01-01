// 风控临时封禁（HTTP 402「账号暂时无法使用相关服务，预计于 YYYY-MM-DD HH:mm:ss (UTC+08:00) 恢复」）冷却台账
// 铁律：绝不让宿主把这种临时风控 402 当成额度用尽去连续重试（重复触发会被升级为永久停用！），
// 转为按上游恢复时间本地冷却，并返回 429 + Retry-After + X-Magpie-Sign-In: kept。
import { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync } from "node:fs"
import { join, dirname } from "node:path"

const FILE = process.env.LOBSTERAI_RISK_BAN_FILE || "D:/MagpieData/lobsterai/risk-ban-until.json"

export function riskBanAccountKey(auth) {
  return String(auth?.uid || auth?.accountId || auth?.userId || auth?.email || "").trim()
}

function readAll() {
  try {
    if (!existsSync(FILE)) return {}
    const j = JSON.parse(readFileSync(FILE, "utf8"))
    return j && typeof j === "object" ? j : {}
  } catch {
    return {}
  }
}

function writeAll(obj) {
  try {
    mkdirSync(dirname(FILE), { recursive: true })
    const tmp = `${FILE}.tmp-${process.pid}`
    writeFileSync(tmp, JSON.stringify(obj, null, 2), "utf8")
    renameSync(tmp, FILE)
  } catch {}
}

// 从正文解析恢复时刻（毫秒时间戳），解析不到默认冷却 24 小时
export function parseRiskBanUntilMs(text, now = Date.now()) {
  const s = String(text || "")
  const m = s.match(/预计于\s*(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\s*\((UTC[+-]\d{2}:\d{2})\)/)
  if (m) {
    const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}${m[7].replace("UTC", "")}`
    const t = Date.parse(iso)
    if (Number.isFinite(t) && t > now) return Math.min(t, now + 72 * 3600_000)
  }
  const m2 = s.match(/(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})/)
  if (m2) {
    const iso = m2[1].replace(" ", "T") + "+08:00"
    const t = Date.parse(iso)
    if (Number.isFinite(t) && t > now) return Math.min(t, now + 72 * 3600_000)
  }
  return now + 24 * 3600_000
}

export function isRiskBanMessage(text) {
  const s = String(text || "")
  return /暂时无法使用相关服务/.test(s) || (/恢复/.test(s) && /再次.*永久|永久停用|异常使用/.test(s))
}

export function getRiskBan(auth) {
  const k = riskBanAccountKey(auth)
  if (!k) return null
  const all = readAll()
  const rec = all[k]
  if (!rec || Number(rec.untilMs) <= Date.now()) {
    if (rec) {
      delete all[k]
      writeAll(all)
    }
    return null
  }
  return rec
}

export function recordRiskBan(auth, text) {
  const k = riskBanAccountKey(auth) || ("anon_" + String(auth?.access || "").slice(-12))
  const untilMs = parseRiskBanUntilMs(text)
  const all = readAll()
  all[k] = { untilMs, reason: String(text || "").slice(0, 200), at: new Date().toISOString() }
  writeAll(all)
  return all[k]
}

export function clearRiskBanIfHealthy(auth) {
  const k = riskBanAccountKey(auth)
  if (!k) return
  const all = readAll()
  if (all[k]) {
    delete all[k]
    writeAll(all)
  }
}
