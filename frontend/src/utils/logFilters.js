export const ALL_VENDORS = 'all'

export function filterLogs(logs, vendor, ipQuery) {
  const normalizedQuery = ipQuery.trim()
  if (vendor === ALL_VENDORS && !normalizedQuery) return logs
  return logs.filter(
    (log) =>
      (vendor === ALL_VENDORS || log.Vendor === vendor) &&
      (!normalizedQuery || String(log.Source_IP ?? '').includes(normalizedQuery)),
  )
}

export function isFilterActive(vendor, ipQuery) {
  return vendor !== ALL_VENDORS || ipQuery.trim() !== ''
}
