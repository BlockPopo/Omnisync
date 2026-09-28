const replayTimeFormatter = new Intl.DateTimeFormat('sv-SE', {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
})

export function parseTimestamp(timestamp) {
  return Date.parse(timestamp)
}

export function getReplayTimeRange(logs) {
  const eventTimes = logs.map((log) => parseTimestamp(log.Timestamp)).filter(Number.isFinite)
  if (eventTimes.length === 0) return null
  return { start: Math.min(...eventTimes), end: Math.max(...eventTimes) }
}

export function isLoggedBefore(log, replayTime) {
  const eventTime = parseTimestamp(log.Timestamp)
  return !Number.isFinite(eventTime) || eventTime <= replayTime
}

export function formatReplayTime(epochMs) {
  return replayTimeFormatter.format(new Date(epochMs))
}
