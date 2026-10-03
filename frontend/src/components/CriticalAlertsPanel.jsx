import { formatReplayTime } from '../utils/replayTime.js'
import { BURST_THRESHOLD } from '../utils/threatDetection.js'

function AlertStatusBadge({ isActive }) {
  if (isActive) {
    return (
      <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-rose-400">
        Active
      </span>
    )
  }
  return (
    <span className="rounded bg-slate-700/60 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
      Inactive (종료됨)
    </span>
  )
}

function AlertItem({ alert, onBlockIp }) {
  const { isActive } = alert
  const cardStyle = isActive
    ? 'border-rose-500/30 bg-rose-500/5'
    : 'border-slate-700 bg-slate-800/40 opacity-50 grayscale'

  return (
    <li className={`rounded-md border px-3 py-2.5 transition-all duration-500 ${cardStyle}`}>
      <div className="flex items-center justify-between gap-2">
        <span className={`font-mono text-sm font-semibold ${isActive ? 'text-rose-300' : 'text-slate-300'}`}>
          {alert.ip}
        </span>
        <div className="flex items-center gap-1.5">
          <AlertStatusBadge isActive={isActive} />
          <span
            className={`rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold ${
              isActive ? 'bg-rose-500/15 text-rose-400' : 'bg-slate-700/60 text-slate-400'
            }`}
          >
            ×{alert.peakCount}
          </span>
        </div>
      </div>
      <p className="mt-1 text-xs text-slate-400">{alert.vendors.join(' · ')}</p>
      <dl className="mt-1.5 grid grid-cols-[auto_1fr] gap-x-2 font-mono text-[11px] text-slate-500">
        <dt>first seen</dt>
        <dd className="text-right">{formatReplayTime(alert.firstSeenAt)}</dd>
        <dt>last seen</dt>
        <dd className="text-right">{formatReplayTime(alert.lastSeenAt)}</dd>
      </dl>
      <button
        type="button"
        onClick={() => onBlockIp(alert.ip)}
        disabled={!isActive}
        title={isActive ? undefined : '최근 수집 윈도우에서 악성 행위가 관측되지 않아 대응이 비활성화되었습니다.'}
        className="mt-2.5 flex w-full items-center justify-center gap-1.5 rounded-md bg-rose-600/90 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-rose-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-rose-400 disabled:cursor-not-allowed disabled:bg-slate-700 disabled:text-slate-400"
      >
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="h-3.5 w-3.5">
          <circle cx="12" cy="12" r="9" />
          <path strokeLinecap="round" d="M5.6 5.6l12.8 12.8" />
        </svg>
        방화벽 차단 (Block IP)
      </button>
    </li>
  )
}

function CriticalAlertsPanel({ alerts, onBlockIp }) {
  const activeCount = alerts.filter((alert) => alert.isActive).length

  return (
    <section className="flex max-h-80 flex-col rounded-lg border border-slate-700 bg-slate-800/50 xl:max-h-[calc(100vh-10rem)]">
      <header className="flex items-center justify-between border-b border-slate-700 px-4 py-3">
        <div className="flex items-center gap-2">
          <span className={`h-2 w-2 rounded-full ${activeCount > 0 ? 'animate-pulse bg-rose-500' : 'bg-slate-600'}`} />
          <h2 className="text-sm font-semibold text-slate-200">중요 알람 (Critical Alerts)</h2>
        </div>
        <span className="font-mono text-xs text-slate-500">
          <span className={activeCount > 0 ? 'text-rose-400' : undefined}>{activeCount}</span> / {alerts.length}
        </span>
      </header>
      <p className="border-b border-slate-700/60 px-4 py-2 text-[11px] text-slate-500">
        동일 Source IP의 blocked/dropped {BURST_THRESHOLD}건 이상 · 최근 윈도우에서 미관측 시 Inactive
      </p>
      {alerts.length > 0 ? (
        <ul className="grid flex-1 content-start gap-2 overflow-y-auto p-3 sm:grid-cols-2 xl:grid-cols-1">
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

export default CriticalAlertsPanel
