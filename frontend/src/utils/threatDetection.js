import { parseTimestamp } from './replayTime.js'

export const DEFAULT_BURST_THRESHOLD = 5
const BURST_COUNTED_ACTIONS = new Set(['blocked', 'dropped', 'quarantined'])
const UNKNOWN_IP = 'N/A'

/** The backend owns the threshold (`metrics.alert_threshold`); fall back only if it is missing or invalid. */
export function resolveBurstThreshold(serverThreshold) {
  return Number.isInteger(serverThreshold) && serverThreshold > 0 ? serverThreshold : DEFAULT_BURST_THRESHOLD
}

export function detectBurstSources(logs, threshold = DEFAULT_BURST_THRESHOLD) {
  const statsByIp = new Map()

  for (const log of logs) {
    if (!BURST_COUNTED_ACTIONS.has(log.Action) || !log.Source_IP || log.Source_IP === UNKNOWN_IP) continue
    const stats = statsByIp.get(log.Source_IP) ?? {
      ip: log.Source_IP,
      count: 0,
      firstSeenAt: Number.POSITIVE_INFINITY,
      lastSeenAt: 0,
      vendors: new Set(),
    }
    const eventTime = parseTimestamp(log.Timestamp)
    stats.count += 1
    stats.vendors.add(log.Vendor)
    if (Number.isFinite(eventTime)) {
      stats.firstSeenAt = Math.min(stats.firstSeenAt, eventTime)
      stats.lastSeenAt = Math.max(stats.lastSeenAt, eventTime)
    }
    statsByIp.set(log.Source_IP, stats)
  }

  return [...statsByIp.values()]
    .filter((stats) => stats.count >= threshold)
    .map((stats) => ({ ...stats, vendors: [...stats.vendors] }))
}

export function collectMaliciousSourceIps(logs) {
  const maliciousIps = new Set()
  for (const log of logs) {
    if (BURST_COUNTED_ACTIONS.has(log.Action) && log.Source_IP && log.Source_IP !== UNKNOWN_IP) {
      maliciousIps.add(log.Source_IP)
    }
  }
  return maliciousIps
}

export function isActionableAlert(alert) {
  return alert.isActive && !alert.isBlocked
}

function alertDisplayRank(alert) {
  if (isActionableAlert(alert)) return 0
  return alert.isBlocked ? 1 : 2
}

export function withAlertActivity(alerts, maliciousIps, blockedIps) {
  return alerts
    .map((alert) => ({ ...alert, isActive: maliciousIps.has(alert.ip), isBlocked: blockedIps.has(alert.ip) }))
    .sort((a, b) => alertDisplayRank(a) - alertDisplayRank(b) || b.lastSeenAt - a.lastSeenAt)
}

export const MAX_TRACKED_ALERTS = 100

function mergeAlertWithBurst(existing, burst) {
  const merged = {
    ip: burst.ip,
    firstSeenAt: Math.min(existing?.firstSeenAt ?? Number.POSITIVE_INFINITY, burst.firstSeenAt),
    lastSeenAt: Math.max(existing?.lastSeenAt ?? 0, burst.lastSeenAt),
    peakCount: Math.max(existing?.peakCount ?? 0, burst.count),
    vendors: [...new Set([...(existing?.vendors ?? []), ...burst.vendors])],
  }

  const isUnchanged =
    existing &&
    existing.firstSeenAt === merged.firstSeenAt &&
    existing.lastSeenAt === merged.lastSeenAt &&
    existing.peakCount === merged.peakCount &&
    existing.vendors.length === merged.vendors.length
  return isUnchanged ? existing : merged
}

/** Returns `existingAlerts` itself when no burst changed anything, so polling stays render-free. */
export function mergeCriticalAlerts(existingAlerts, bursts) {
  const alertsByIp = new Map(existingAlerts.map((alert) => [alert.ip, alert]))
  let hasChanged = false

  for (const burst of bursts) {
    const existing = alertsByIp.get(burst.ip)
    const merged = mergeAlertWithBurst(existing, burst)
    if (merged !== existing) {
      alertsByIp.set(burst.ip, merged)
      hasChanged = true
    }
  }

  if (!hasChanged) return existingAlerts
  return [...alertsByIp.values()].sort((a, b) => b.lastSeenAt - a.lastSeenAt).slice(0, MAX_TRACKED_ALERTS)
}
