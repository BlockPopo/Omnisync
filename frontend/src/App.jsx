import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import CriticalAlertsPanel from './components/CriticalAlertsPanel.jsx'
import MetricsCards from './components/MetricsCards.jsx'
import MitreWidget from './components/MitreWidget.jsx'
import TimelineReplay from './components/TimelineReplay.jsx'
import ToastStack from './components/ToastStack.jsx'
import TrafficChart from './components/TrafficChart.jsx'
import { formatReplayTime, getReplayTimeRange, isLoggedBefore } from './utils/replayTime.js'
import {
  collectMaliciousSourceIps,
  detectBurstSources,
  mergeCriticalAlerts,
  withAlertActivity,
} from './utils/threatDetection.js'

const LOGS_API_URL = 'http://127.0.0.1:8000/api/logs'
const BLOCK_IP_API_URL = 'http://127.0.0.1:8000/api/response/block-ip'
const POLL_INTERVAL_MS = 2000
const MAX_VISIBLE_TOASTS = 4

const TABLE_COLUMNS = ['Event ID', 'Timestamp', 'Vendor', 'Source IP', 'Action', 'Details', 'Analysis']

const THREAT_ACTIONS = new Set(['blocked', 'dropped', 'denied', 'quarantined'])
const SAFE_ACTIONS = new Set(['allowed', 'accepted', 'passed', 'delivered'])

const PAYLOAD_FIELDS_BY_VENDOR = {
  Apache: ['uri'],
  'MS-Exchange': ['subject', 'sender'],
}
const HASH_UNAVAILABLE = 'unavailable'
const HASH_PREVIEW_HEAD = 10
const HASH_PREVIEW_TAIL = 13
const COPY_FEEDBACK_MS = 1500

const REPLAY_TICK_MS = 100
const REPLAY_FULL_DURATION_MS = 15000
const COPY_STATUS_LABELS = { idle: '복사', copied: '복사됨', failed: '복사 실패' }

function extractSuspiciousPayload(log) {
  const details = log.Details ?? {}
  const riskField = (PAYLOAD_FIELDS_BY_VENDOR[log.Vendor] ?? []).find((field) => details[field])

  return {
    eventId: log.Event_ID,
    vendor: log.Vendor,
    field: riskField ?? 'details',
    value: riskField ? String(details[riskField]) : JSON.stringify(details),
  }
}

async function computeSha256(text) {
  if (!globalThis.crypto?.subtle) return null
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function copyWithSelectionFallback(text) {
  const textarea = document.createElement('textarea')
  textarea.value = text
  textarea.setAttribute('readonly', '')
  textarea.className = 'fixed -left-[9999px] opacity-0'
  document.body.appendChild(textarea)
  textarea.select()
  const isCopied = document.execCommand('copy')
  textarea.remove()
  return isCopied
}

async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return copyWithSelectionFallback(text)
  }
}

function formatHashPreview(hash) {
  return `${hash.slice(0, HASH_PREVIEW_HEAD)}...${hash.slice(-HASH_PREVIEW_TAIL)}`
}

function getActionBadgeStyle(action) {
  if (THREAT_ACTIONS.has(action)) return 'bg-rose-500/10 text-rose-400 ring-rose-500/30'
  if (SAFE_ACTIONS.has(action)) return 'bg-emerald-500/10 text-emerald-400 ring-emerald-500/30'
  return 'bg-slate-500/10 text-slate-400 ring-slate-500/30'
}

function ActionBadge({ action }) {
  return (
    <span
      className={`inline-flex rounded-md px-2 py-0.5 text-xs font-semibold uppercase ring-1 ring-inset ${getActionBadgeStyle(action)}`}
    >
      {action}
    </span>
  )
}

function DetailsList({ details }) {
  return (
    <dl className="space-y-0.5">
      {Object.entries(details ?? {}).map(([key, value]) => (
        <div key={key} className="flex gap-2">
          <dt className="shrink-0 text-slate-500">{key}:</dt>
          <dd className="break-words font-mono text-slate-300">{String(value)}</dd>
        </div>
      ))}
    </dl>
  )
}

function CloseIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="h-5 w-5">
      <path strokeLinecap="round" d="M6 6l12 12M18 6L6 18" />
    </svg>
  )
}

function HashIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="h-4 w-4 shrink-0 text-amber-400">
      <path strokeLinecap="round" d="M9 3L7 21M17 3l-2 18M4 8h17M3 16h17" />
    </svg>
  )
}

function WarningIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="h-5 w-5 text-rose-400">
      <path strokeLinejoin="round" d="M12 3L2 21h20L12 3z" />
      <path strokeLinecap="round" d="M12 10v5M12 18h.01" />
    </svg>
  )
}

function HashBadge({ hash }) {
  const [copyStatus, setCopyStatus] = useState('idle')

  useEffect(() => {
    if (copyStatus === 'idle') return
    const timer = setTimeout(() => setCopyStatus('idle'), COPY_FEEDBACK_MS)
    return () => clearTimeout(timer)
  }, [copyStatus])

  const isHashReady = Boolean(hash) && hash !== HASH_UNAVAILABLE
  const hashLabel = isHashReady ? formatHashPreview(hash) : hash ? '계산 불가' : '계산 중...'

  const copyHash = async () => {
    setCopyStatus((await copyToClipboard(hash)) ? 'copied' : 'failed')
  }

  return (
    <button
      type="button"
      onClick={copyHash}
      disabled={!isHashReady}
      title={isHashReady ? hash : undefined}
      className="inline-flex max-w-full items-center gap-2 rounded-md bg-amber-500/10 px-3 py-1.5 font-mono text-xs text-amber-200 ring-1 ring-inset ring-amber-500/30 transition-colors hover:bg-amber-500/20 disabled:cursor-not-allowed disabled:opacity-60"
    >
      <HashIcon />
      <span className="truncate">Hash: {hashLabel}</span>
      <span className="shrink-0 font-sans text-amber-400">{COPY_STATUS_LABELS[copyStatus]}</span>
    </button>
  )
}

function PayloadModal({ payload, onClose }) {
  const [hash, setHash] = useState(null)

  useEffect(() => {
    let isCancelled = false
    computeSha256(payload.value)
      .then((digest) => !isCancelled && setHash(digest ?? HASH_UNAVAILABLE))
      .catch(() => !isCancelled && setHash(HASH_UNAVAILABLE))
    return () => {
      isCancelled = true
    }
  }, [payload.value])

  useEffect(() => {
    const closeOnEscape = (event) => event.key === 'Escape' && onClose()
    window.addEventListener('keydown', closeOnEscape)
    return () => window.removeEventListener('keydown', closeOnEscape)
  }, [onClose])

  const closeOnOverlayClick = (event) => {
    if (event.target === event.currentTarget) onClose()
  }

  return (
    <div
      onClick={closeOnOverlayClick}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="payload-modal-title"
        className="w-full max-w-2xl rounded-xl border border-rose-500/50 bg-slate-900 shadow-2xl shadow-rose-950/40"
      >
        <header className="flex items-center justify-between border-b border-slate-700 px-6 py-4">
          <div className="flex items-center gap-2">
            <WarningIcon />
            <h2 id="payload-modal-title" className="text-lg font-bold text-rose-400">
              의심 페이로드
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="닫기"
            className="rounded-md p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-200"
          >
            <CloseIcon />
          </button>
        </header>

        <div className="space-y-4 px-6 py-5">
          <p className="text-xs text-slate-500">
            <span className="font-mono text-cyan-300">{payload.eventId}</span> · {payload.vendor} ·{' '}
            <span className="font-mono">{payload.field}</span>
          </p>
          <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-rose-500/40 bg-rose-950/40 p-4 font-mono text-sm text-rose-200">
            {payload.value}
          </pre>
          <HashBadge hash={hash} />
        </div>
      </div>
    </div>
  )
}

function LogTable({ logs, onAnalyze }) {
  const newestFirstLogs = useMemo(() => [...logs].reverse(), [logs])

  return (
    <div className="max-h-[32rem] overflow-auto rounded-lg border border-slate-700">
      <table className="w-full text-left text-sm">
        <thead className="sticky top-0 z-10 bg-slate-800 text-xs uppercase tracking-wider text-slate-400">
          <tr>
            {TABLE_COLUMNS.map((column) => (
              <th key={column} className="border-b border-slate-700 px-4 py-3 font-semibold">
                {column}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-700">
          {logs.length === 0 && (
            <tr>
              <td colSpan={TABLE_COLUMNS.length} className="px-4 py-8 text-center text-slate-500">
                현재 리플레이 시점 이전에 발생한 이벤트가 없습니다.
              </td>
            </tr>
          )}
          {newestFirstLogs.map((log) => (
            <tr key={log.Event_ID} className="transition-colors hover:bg-slate-800/50">
              <td className="whitespace-nowrap px-4 py-3 font-mono text-cyan-300">{log.Event_ID}</td>
              <td className="whitespace-nowrap px-4 py-3 font-mono">{log.Timestamp}</td>
              <td className="whitespace-nowrap px-4 py-3">{log.Vendor}</td>
              <td className="whitespace-nowrap px-4 py-3 font-mono">{log.Source_IP}</td>
              <td className="whitespace-nowrap px-4 py-3">
                <ActionBadge action={log.Action} />
              </td>
              <td className="min-w-80 px-4 py-3">
                <DetailsList details={log.Details} />
              </td>
              <td className="whitespace-nowrap px-4 py-3 text-right">
                <button
                  type="button"
                  onClick={() => onAnalyze(log)}
                  className="rounded-md border border-cyan-500/40 px-3 py-1 text-xs font-semibold text-cyan-300 transition-colors hover:bg-cyan-500/10"
                >
                  분석
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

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

  const alertsWithActivity = useMemo(
    () => withAlertActivity(criticalAlerts, collectMaliciousSourceIps(logs)),
    [criticalAlerts, logs],
  )

  const replayTimeRange = useMemo(() => getReplayTimeRange(logs), [logs])
  const isLive = currentReplayTime === null
  const effectiveReplayTime = currentReplayTime ?? replayTimeRange?.end ?? Number.POSITIVE_INFINITY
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
        const nextTime = previousTime + stepMs
        return nextTime >= end ? null : nextTime
      })
    }, REPLAY_TICK_MS)
    return () => clearInterval(timer)
  }, [isPlaybackActive, replayTimeRange])

  const toggleReplay = () => {
    if (!replayTimeRange) return
    if (isPlaybackActive) {
      setIsReplaying(false)
      return
    }
    if (isLive) setCurrentReplayTime(replayTimeRange.start)
    setIsReplaying(true)
  }

  const seekReplay = (replayTime) => {
    if (!isPlaybackActive) setIsReplaying(false)
    setCurrentReplayTime(replayTimeRange && replayTime >= replayTimeRange.end ? null : replayTime)
  }

  const goLive = () => {
    setIsReplaying(false)
    setCurrentReplayTime(null)
  }

  const openPayloadModal = (log) => setSelectedPayload(extractSuspiciousPayload(log))
  const closePayloadModal = useCallback(() => setSelectedPayload(null), [])
  const dismissToast = useCallback((toastId) => {
    setToasts((currentToasts) => currentToasts.filter((toast) => toast.id !== toastId))
  }, [])

  const pushToasts = useCallback((newToasts) => {
    setToasts((currentToasts) => [...currentToasts, ...newToasts].slice(-MAX_VISIBLE_TOASTS))
  }, [])

  const registerCriticalAlerts = useCallback(
    (latestLogs) => {
      const bursts = detectBurstSources(latestLogs).filter((burst) => !resolvedIpsRef.current.has(burst.ip))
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

  const blockMaliciousIp = async (ip) => {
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
      pushToasts([{ id: `block-failed-${ip}-${Date.now()}`, variant: 'blockFailed', ip, reason: blockError.message }])
    }
  }

  useEffect(() => {
    let inFlightController = null

    const pollLogs = async () => {
      if (inFlightController) return
      const controller = new AbortController()
      inFlightController = controller
      try {
        const response = await fetch(LOGS_API_URL, { signal: controller.signal })
        if (!response.ok) throw new Error(`HTTP ${response.status}`)
        const payload = await response.json()
        const latestLogs = payload.logs ?? []
        setLogs(latestLogs)
        setMetrics(payload.metrics ?? null)
        setError(null)
        setLastSyncedAt(Date.now())
        registerCriticalAlerts(latestLogs)
      } catch (fetchError) {
        if (fetchError.name === 'AbortError') return
        setError(fetchError.message)
      } finally {
        if (inFlightController === controller) inFlightController = null
        if (!controller.signal.aborted) setIsLoading(false)
      }
    }

    pollLogs()
    const timer = setInterval(pollLogs, POLL_INTERVAL_MS)
    return () => {
      clearInterval(timer)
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
        <MetricsCards metrics={metrics} />
        <TrafficChart trend={metrics?.traffic_trend} />
        <div className="grid flex-1 items-start gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
          <aside className="xl:sticky xl:top-8 xl:col-start-2 xl:row-start-1">
            <CriticalAlertsPanel alerts={alertsWithActivity} onBlockIp={blockMaliciousIp} />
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
