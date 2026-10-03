import { formatReplayTime } from '../utils/replayTime.js'
import { BURST_THRESHOLD } from '../utils/threatDetection.js'

function AlertItem({ alert, onBlockIp }) {
  return (
    <li className="rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono text-sm font-semibold text-rose-300">{alert.ip}</span>
        <span className="rounded bg-rose-500/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-rose-400">
          ×{alert.peakCount}
        </span>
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
        className="mt-2.5 flex w-full items-center justify-center gap-1.5 rounded-md bg-rose-600/90 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-rose-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-rose-400"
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
  const hasAlerts = alerts.length > 0

  return (
    <section className="flex max-h-80 flex-col rounded-lg border border-slate-700 bg-slate-800/50 xl:max-h-[calc(100vh-10rem)]">
      <header className="flex items-center justify-between border-b border-slate-700 px-4 py-3">
        <div className="flex items-center gap-2">
          <span className={`h-2 w-2 rounded-full ${hasAlerts ? 'animate-pulse bg-rose-500' : 'bg-slate-600'}`} />
          <h2 className="text-sm font-semibold text-slate-200">중요 알람 (Critical Alerts)</h2>
        </div>
        <span className="font-mono text-xs text-slate-500">{alerts.length}</span>
      </header>
      <p className="border-b border-slate-700/60 px-4 py-2 text-[11px] text-slate-500">
        동일 Source IP의 blocked/dropped {BURST_THRESHOLD}건 이상
      </p>
      {hasAlerts ? (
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
