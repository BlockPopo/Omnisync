import { parseTimestamp } from './replayTime.js'

export const BURST_THRESHOLD = 5
const BURST_ACTIONS = new Set(['blocked', 'dropped'])
const UNKNOWN_IP = 'N/A'

export function detectBurstSources(logs, threshold = BURST_THRESHOLD) {
  const statsByIp = new Map()

  for (const log of logs) {
    if (!BURST_ACTIONS.has(log.Action) || !log.Source_IP || log.Source_IP === UNKNOWN_IP) continue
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
    if (BURST_ACTIONS.has(log.Action) && log.Source_IP && log.Source_IP !== UNKNOWN_IP) {
      maliciousIps.add(log.Source_IP)
    }
  }
  return maliciousIps
}

export function withAlertActivity(alerts, maliciousIps) {
  return alerts
    .map((alert) => ({ ...alert, isActive: maliciousIps.has(alert.ip) }))
    .sort((a, b) => Number(b.isActive) - Number(a.isActive) || b.lastSeenAt - a.lastSeenAt)
}

export function mergeCriticalAlerts(existingAlerts, bursts) {
  const alertsByIp = new Map(existingAlerts.map((alert) => [alert.ip, alert]))

  for (const burst of bursts) {
    const existing = alertsByIp.get(burst.ip)
    alertsByIp.set(burst.ip, {
      ip: burst.ip,
      firstSeenAt: Math.min(existing?.firstSeenAt ?? Number.POSITIVE_INFINITY, burst.firstSeenAt),
      lastSeenAt: Math.max(existing?.lastSeenAt ?? 0, burst.lastSeenAt),
      peakCount: Math.max(existing?.peakCount ?? 0, burst.count),
      vendors: [...new Set([...(existing?.vendors ?? []), ...burst.vendors])],
    })
  }

  return [...alertsByIp.values()].sort((a, b) => b.lastSeenAt - a.lastSeenAt)
}
