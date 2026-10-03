import { useCallback, useEffect, useMemo, useState } from 'react'
import { getReplayTimeRange, isLoggedBefore } from '../utils/replayTime.js'

const REPLAY_TICK_MS = 100
const REPLAY_FULL_DURATION_MS = 15000

/** Attack-replay state over a sliding log window. `currentReplayTime === null` means LIVE. */
export function useReplay(logs) {
  const [currentReplayTime, setCurrentReplayTime] = useState(null)
  const [isReplaying, setIsReplaying] = useState(false)

  const replayTimeRange = useMemo(() => getReplayTimeRange(logs), [logs])
  const isLive = currentReplayTime === null
  const effectiveReplayTime = isLive
    ? (replayTimeRange?.end ?? Number.POSITIVE_INFINITY)
    : Math.max(currentReplayTime, replayTimeRange?.start ?? currentReplayTime)
  const replayedLogs = useMemo(
    () => (isLive ? logs : logs.filter((log) => isLoggedBefore(log, effectiveReplayTime))),
    [logs, isLive, effectiveReplayTime],
  )
  const isPlaybackActive = isReplaying && !isLive

  useEffect(() => {
    if (!isPlaybackActive) return
    const { start, end } = replayTimeRange
    const stepMs = Math.max((end - start) / (REPLAY_FULL_DURATION_MS / REPLAY_TICK_MS), 1)
    const timer = setInterval(() => {
      setCurrentReplayTime((previousTime) => {
        if (previousTime === null) return null
        const nextTime = Math.max(previousTime, start) + stepMs
        return nextTime >= end ? null : nextTime
      })
    }, REPLAY_TICK_MS)
    return () => clearInterval(timer)
  }, [isPlaybackActive, replayTimeRange])

  const toggleReplay = useCallback(() => {
    if (!replayTimeRange) return
    if (isPlaybackActive) {
      setIsReplaying(false)
      return
    }
    if (isLive) setCurrentReplayTime(replayTimeRange.start)
    setIsReplaying(true)
  }, [replayTimeRange, isPlaybackActive, isLive])

  const seekReplay = useCallback(
    (replayTime) => {
      if (!isPlaybackActive) setIsReplaying(false)
      setCurrentReplayTime(replayTimeRange && replayTime >= replayTimeRange.end ? null : replayTime)
    },
    [replayTimeRange, isPlaybackActive],
  )

  const goLive = useCallback(() => {
    setIsReplaying(false)
    setCurrentReplayTime(null)
  }, [])

  return {
    replayTimeRange,
    isLive,
    effectiveReplayTime,
    replayedLogs,
    isPlaybackActive,
    toggleReplay,
    seekReplay,
    goLive,
  }
}
