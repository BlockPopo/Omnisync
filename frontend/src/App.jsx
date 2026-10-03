import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import ChartErrorBoundary from './components/ChartErrorBoundary.jsx'
import CriticalAlertsPanel from './components/CriticalAlertsPanel.jsx'
import LogTable from './components/LogTable.jsx'
import MetricsCards from './components/MetricsCards.jsx'
import MitreWidget from './components/MitreWidget.jsx'
import PayloadModal from './components/PayloadModal.jsx'
import TimelineReplay from './components/TimelineReplay.jsx'
import ToastStack from './components/ToastStack.jsx'
import TrafficChartSkeleton from './components/TrafficChartSkeleton.jsx'
import { reconcileLogs } from './utils/logReconciliation.js'
import { extractSuspiciousPayload } from './utils/payload.js'
import { formatReplayTime, getReplayTimeRange, isLoggedBefore } from './utils/replayTime.js'
import {
  collectMaliciousSourceIps,
  detectBurstSources,
  mergeCriticalAlerts,
  resolveBurstThreshold,
  withAlertActivity,
} from './utils/threatDetection.js'

const TrafficChart = lazy(() => import('./components/TrafficChart.jsx'))

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000'
const LOGS_API_URL = `${API_BASE_URL}/api/logs`
const BLOCK_IP_API_URL = `${API_BASE_URL}/api/response/block-ip`
const POLL_INTERVAL_MS = 2000
const MAX_VISIBLE_TOASTS = 4

const REPLAY_TICK_MS = 100
const REPLAY_FULL_DURATION_MS = 15000

function StatusMessage({ children, tone = 'text-slate-400' }) {
  return (
    <div className="flex flex-1 items-center justify-center">
      <p className={`text-lg ${tone}`}>{children}</p>
    </div>
  )
}

function SyncStatus({ lastSyncedAt, error }) {
  if (error) {
    return (
      <span className="flex items-center gap-2 text-xs text-rose-400">
        <span className="h-2 w-2 rounded-full bg-rose-500" />
        연결 끊김 · 재시도 중 ({error})
      </span>
    )
  }

  return (
    <span className="flex items-center gap-2 text-xs text-slate-500">
      <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-400" />
      {lastSyncedAt ? `실시간 동기화 · ${formatReplayTime(lastSyncedAt)}` : '연결 중...'}
    </span>
  )
}

function App() {
  const [logs, setLogs] = useState([])
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState(null)
  const [lastSyncedAt, setLastSyncedAt] = useState(null)
  const [selectedPayload, setSelectedPayload] = useState(null)
  const [currentReplayTime, setCurrentReplayTime] = useState(null)
  const [isReplaying, setIsReplaying] = useState(false)
  const [criticalAlerts, setCriticalAlerts] = useState([])
  const [toasts, setToasts] = useState([])
  const [metrics, setMetrics] = useState(null)
  const alertedIpsRef = useRef(new Set())
  const resolvedIpsRef = useRef(new Set())

  const burstThreshold = resolveBurstThreshold(metrics?.alert_threshold)
  const trafficTrend = Array.isArray(metrics?.traffic_trend) ? metrics.traffic_trend : undefined

  const alertsWithActivity = useMemo(
    () => withAlertActivity(criticalAlerts, collectMaliciousSourceIps(logs)),
    [criticalAlerts, logs],
  )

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

  const openPayloadModal = useCallback((log) => setSelectedPayload(extractSuspiciousPayload(log)), [])
  const closePayloadModal = useCallback(() => setSelectedPayload(null), [])
  const dismissToast = useCallback((toastId) => {
    setToasts((currentToasts) => currentToasts.filter((toast) => toast.id !== toastId))
  }, [])

  const pushToasts = useCallback((newToasts) => {
    setToasts((currentToasts) => [...currentToasts, ...newToasts].slice(-MAX_VISIBLE_TOASTS))
  }, [])

  const registerCriticalAlerts = useCallback(
    (latestLogs, threshold) => {
      const bursts = detectBurstSources(latestLogs, threshold).filter((burst) => !resolvedIpsRef.current.has(burst.ip))
      if (bursts.length === 0) return

      const detectedAt = Date.now()
      const newlyDetected = bursts.filter((burst) => !alertedIpsRef.current.has(burst.ip))
      newlyDetected.forEach((burst) => alertedIpsRef.current.add(burst.ip))

      setCriticalAlerts((existingAlerts) => mergeCriticalAlerts(existingAlerts, bursts))
      if (newlyDetected.length > 0) {
        pushToasts(
          newlyDetected.map((burst) => ({
            id: `burst-${burst.ip}-${detectedAt}`,
            variant: 'burst',
            ip: burst.ip,
            count: burst.count,
          })),
        )
      }
    },
    [pushToasts],
  )

  const blockMaliciousIp = useCallback(
    async (ip) => {
      resolvedIpsRef.current.add(ip)
      setCriticalAlerts((existingAlerts) => existingAlerts.filter((alert) => alert.ip !== ip))

      try {
        const response = await fetch(BLOCK_IP_API_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ip }),
        })
        if (!response.ok) throw new Error(`HTTP ${response.status}`)
        pushToasts([{ id: `block-${ip}-${Date.now()}`, variant: 'blockApplied', ip }])
      } catch (blockError) {
        resolvedIpsRef.current.delete(ip)
        pushToasts([{ id: `block-failed-${ip}-${Date.now()}`, variant: 'blockFailed', ip, reason: blockError.message }])
      }
    },
    [pushToasts],
  )

  useEffect(() => {
    let inFlightController = null

    const pollLogs = async () => {
      if (inFlightController || document.visibilityState === 'hidden') return
      const controller = new AbortController()
      inFlightController = controller
      try {
        const response = await fetch(LOGS_API_URL, { signal: controller.signal })
        if (!response.ok) throw new Error(`HTTP ${response.status}`)
        const payload = await response.json()
        const latestLogs = Array.isArray(payload?.logs) ? payload.logs : []
        const latestMetrics = payload?.metrics ?? null
        setLogs((previousLogs) => reconcileLogs(previousLogs, latestLogs))
        setMetrics(latestMetrics)
        setError(null)
        setLastSyncedAt(Date.now())
        registerCriticalAlerts(latestLogs, resolveBurstThreshold(latestMetrics?.alert_threshold))
      } catch (fetchError) {
        if (fetchError.name === 'AbortError') return
        setError(fetchError.message)
      } finally {
        if (inFlightController === controller) inFlightController = null
        if (!controller.signal.aborted) setIsLoading(false)
      }
    }

    const pollWhenVisible = () => document.visibilityState === 'visible' && pollLogs()

    pollLogs()
    const timer = setInterval(pollLogs, POLL_INTERVAL_MS)
    document.addEventListener('visibilitychange', pollWhenVisible)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange', pollWhenVisible)
      inFlightController?.abort()
    }
  }, [registerCriticalAlerts])

  const renderContent = () => {
    if (isLoading) return <StatusMessage>위협 데이터를 동기화 중입니다...</StatusMessage>
    if (error && logs.length === 0) {
      return (
        <StatusMessage tone="text-rose-400">
          로그 데이터를 불러오지 못했습니다: {error}
        </StatusMessage>
      )
    }
    if (logs.length === 0) return <StatusMessage>수집된 이벤트가 없습니다.</StatusMessage>
    return (
      <div className="flex flex-1 flex-col gap-6">
        <MetricsCards
          totalEvents={metrics?.total_events}
          blockedThreats={metrics?.blocked_threats}
          activeAlerts={metrics?.active_alerts}
        />
        <ChartErrorBoundary>
          <Suspense fallback={<TrafficChartSkeleton />}>
            <TrafficChart trend={trafficTrend} />
          </Suspense>
        </ChartErrorBoundary>
        <div className="grid flex-1 items-start gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
          <aside className="xl:sticky xl:top-8 xl:col-start-2 xl:row-start-1">
            <CriticalAlertsPanel
              alerts={alertsWithActivity}
              burstThreshold={burstThreshold}
              onBlockIp={blockMaliciousIp}
            />
          </aside>
          <div className="flex min-w-0 flex-col gap-6 xl:col-start-1 xl:row-start-1">
            <MitreWidget logs={replayedLogs} />
            <LogTable logs={replayedLogs} onAnalyze={openPayloadModal} />
            {replayTimeRange && (
              <TimelineReplay
                timeRange={replayTimeRange}
                currentTime={effectiveReplayTime}
                isPlaying={isPlaybackActive}
                isLive={isLive}
                onTogglePlay={toggleReplay}
                onSeek={seekReplay}
                onGoLive={goLive}
                replayedCount={replayedLogs.length}
                totalCount={logs.length}
              />
            )}
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="flex min-h-screen flex-col bg-slate-900 text-slate-300 [color-scheme:dark]">
      <header className="flex items-center justify-between border-b border-slate-800 px-8 py-5">
        <h1 className="text-2xl font-bold text-cyan-400">OmniSync: Next-Gen SOC Dashboard</h1>
        <SyncStatus lastSyncedAt={lastSyncedAt} error={error} />
      </header>
      <main className="flex flex-1 flex-col p-8">{renderContent()}</main>
      {selectedPayload && (
        <PayloadModal
          key={selectedPayload.eventId}
          payload={selectedPayload}
          onClose={closePayloadModal}
        />
      )}
      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </div>
  )
}

export default App
