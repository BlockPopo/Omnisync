/**
 * Reuse log objects from the previous poll when their Event_ID is unchanged.
 * Event_IDs are derived from file offset + content, so identical IDs mean identical events.
 * Keeping references stable lets memoized rows/widgets skip re-rendering.
 */
export function reconcileLogs(previousLogs, nextLogs) {
  if (previousLogs.length === 0) return nextLogs

  const previousById = new Map(previousLogs.map((log) => [log.Event_ID, log]))
  let isIdentical = previousLogs.length === nextLogs.length
  const reconciled = nextLogs.map((log, index) => {
    const reused = previousById.get(log.Event_ID) ?? log
    if (reused !== previousLogs[index]) isIdentical = false
    return reused
  })

  return isIdentical ? previousLogs : reconciled
}
