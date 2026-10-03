import { memo, useId, useMemo } from 'react'
import { Link } from 'react-router-dom'
import { formatReplayTime } from '../utils/replayTime.js'

const STATE_TRANSITION = 'transition-all duration-300 ease-out'
const INACTIVE_BLOCK_REASON = '최근 수집 윈도우에서 악성 행위가 관측되지 않아 대응이 비활성화되었습니다.'

function AlertStatusBadge({ isActive }) {
  const toneStyle = isActive ? 'bg-rose-500/15 text-rose-400' : 'bg-slate-700/60 text-slate-400'
  return (
    <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${STATE_TRANSITION} ${toneStyle}`}>
      {isActive ? 'Active' : 'Inactive (종료됨)'}
    </span>
  )
}

function BlockIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true" className="h-3.5 w-3.5">
      <circle cx="12" cy="12" r="9" />
      <path strokeLinecap="round" d="M5.6 5.6l12.8 12.8" />
    </svg>
  )
}

function isSameAlertView(previous, next) {
  const a = previous.alert
  const b = next.alert
  return (
    previous.onBlockIp === next.onBlockIp &&
    a.ip === b.ip &&
    a.isActive === b.isActive &&
    a.peakCount === b.peakCount &&
    a.firstSeenAt === b.firstSeenAt &&
    a.lastSeenAt === b.lastSeenAt &&
    a.vendors.join() === b.vendors.join()
  )
}

const AlertItem = memo(function AlertItem({ alert, onBlockIp }) {
  const { isActive } = alert
  const inactiveReasonId = useId()
  const cardStyle = isActive
    ? 'border-rose-500/30 bg-rose-500/5 opacity-100 grayscale-0 hover:border-rose-500/50 hover:bg-rose-500/10'
    : 'border-slate-700 bg-slate-800/40 opacity-50 grayscale hover:opacity-70'

  return (
    <li className={`min-w-0 rounded-md border px-3 py-2.5 ${STATE_TRANSITION} ${cardStyle}`}>
      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1.5">
        <Link
          to={`/logs?ip=${encodeURIComponent(alert.ip)}`}
          title={`${alert.ip} 관련 로그 상세 분석`}
          className={`min-w-0 break-all rounded font-mono text-sm font-semibold underline-offset-4 hover:underline ${STATE_TRANSITION} ${
            isActive ? 'text-rose-300' : 'text-slate-300'
          }`}
        >
          {alert.ip}
        </Link>
        <div className="flex shrink-0 items-center gap-1.5">
          <AlertStatusBadge isActive={isActive} />
          <span
            className={`rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold ${STATE_TRANSITION} ${
              isActive ? 'bg-rose-500/15 text-rose-400' : 'bg-slate-700/60 text-slate-400'
            }`}
          >
            ×{alert.peakCount}
          </span>
        </div>
      </div>
      <p className="mt-1 break-words text-xs text-slate-400">{alert.vendors.join(' · ')}</p>
      <dl className="mt-1.5 grid grid-cols-[auto_minmax(0,1fr)] gap-x-2 font-mono text-[11px] text-slate-500">
        <dt className="whitespace-nowrap">first seen</dt>
        <dd className="truncate text-right">{formatReplayTime(alert.firstSeenAt)}</dd>
        <dt className="whitespace-nowrap">last seen</dt>
        <dd className="truncate text-right">{formatReplayTime(alert.lastSeenAt)}</dd>
      </dl>
      <button
        type="button"
        onClick={() => onBlockIp(alert)}
        disabled={!isActive}
        aria-label={`${alert.ip} 방화벽 차단`}
        aria-describedby={isActive ? undefined : inactiveReasonId}
        title={isActive ? undefined : INACTIVE_BLOCK_REASON}
        className={`mt-2.5 flex w-full min-w-0 items-center justify-center gap-1.5 rounded-md bg-rose-600/90 px-3 py-1.5 text-xs font-semibold text-white ${STATE_TRANSITION} hover:bg-rose-500 active:bg-rose-700 disabled:cursor-not-allowed disabled:bg-slate-700 disabled:text-slate-400`}
      >
        <BlockIcon />
        <span className="truncate">방화벽 차단 (Block IP)</span>
      </button>
      {!isActive && (
        <p id={inactiveReasonId} className="sr-only">
          {INACTIVE_BLOCK_REASON}
        </p>
      )}
    </li>
  )
}, isSameAlertView)

function CriticalAlertsPanel({ alerts, burstThreshold, onBlockIp }) {
  const activeCount = useMemo(() => alerts.filter((alert) => alert.isActive).length, [alerts])

  return (
    <section
      aria-labelledby="critical-alerts-title"
      className="flex max-h-[28rem] min-w-0 flex-col rounded-lg border border-slate-700 bg-slate-800/50 lg:max-h-[calc(100vh-10rem)]"
    >
      <header className="flex items-center justify-between gap-3 border-b border-slate-700 px-4 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <span
            aria-hidden="true"
            className={`h-2 w-2 shrink-0 rounded-full transition-colors duration-300 ${activeCount > 0 ? 'animate-pulse bg-rose-500' : 'bg-slate-600'}`}
          />
          <h2 id="critical-alerts-title" className="truncate text-sm font-semibold text-slate-200">
            중요 알람 (Critical Alerts)
          </h2>
        </div>
        <span className="shrink-0 font-mono text-xs text-slate-500">
          <span className={activeCount > 0 ? 'text-rose-400' : undefined}>{activeCount}</span> / {alerts.length}
        </span>
      </header>
      <p className="border-b border-slate-700/60 px-4 py-2 text-[11px] text-slate-500">
        동일 Source IP의 blocked/dropped {burstThreshold}건 이상 · 최근 윈도우에서 미관측 시 Inactive
      </p>
      {alerts.length > 0 ? (
        <ul className="relative grid min-h-0 flex-1 grid-cols-1 content-start gap-2 overflow-y-auto p-3">
          {alerts.map((alert) => (
            <AlertItem key={alert.ip} alert={alert} onBlockIp={onBlockIp} />
          ))}
        </ul>
      ) : (
        <p className="px-4 py-8 text-center text-sm text-slate-500">탐지된 중요 위협이 없습니다.</p>
      )}
    </section>
  )
}

export default memo(CriticalAlertsPanel)
