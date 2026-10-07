import { memo, useId, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { formatReplayTime } from '../utils/replayTime.js'
import { isActionableAlert } from '../utils/threatDetection.js'
import ConfirmDialog from './ConfirmDialog.jsx'

const STATE_TRANSITION = 'transition-all duration-300 ease-out'
const INACTIVE_BLOCK_REASON = '최근 수집 윈도우에서 악성 행위가 관측되지 않아 대응이 비활성화되었습니다.'
const ALREADY_BLOCKED_REASON = 'SOAR 플레이북으로 이미 차단된 IP입니다. 중복 차단은 허용되지 않습니다.'

const ALERT_STATES = {
  actionable: {
    badge: 'Active',
    badgeTone: 'bg-rose-500/15 text-rose-400',
    card: 'border-rose-500/30 bg-rose-500/5 opacity-100 grayscale-0 hover:border-rose-500/50 hover:bg-rose-500/10',
    ipTone: 'text-rose-300',
  },
  blocked: {
    badge: 'Blocked',
    badgeTone: 'bg-emerald-500/15 text-emerald-400',
    card: 'border-emerald-500/30 bg-emerald-500/5 opacity-90 hover:border-emerald-500/50',
    ipTone: 'text-emerald-300',
  },
  inactive: {
    badge: 'Inactive (종료됨)',
    badgeTone: 'bg-slate-700/60 text-slate-400',
    card: 'border-slate-700 bg-slate-800/40 opacity-50 grayscale hover:opacity-70',
    ipTone: 'text-slate-300',
  },
}

const BUTTON_BASE =
  'mt-2.5 flex w-full min-w-0 items-center justify-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition-all duration-300 ease-out'
const BUTTON_TONES = {
  actionable: 'bg-rose-600/90 text-white hover:bg-rose-500 active:bg-rose-700',
  blocked: 'cursor-not-allowed bg-emerald-500/10 text-emerald-300 ring-1 ring-inset ring-emerald-500/30',
  inactive: 'cursor-not-allowed bg-slate-700 text-slate-400',
}

function alertStateKey(alert) {
  if (alert.isBlocked) return 'blocked'
  return alert.isActive ? 'actionable' : 'inactive'
}

function AlertStatusBadge({ state }) {
  return (
    <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${STATE_TRANSITION} ${state.badgeTone}`}>
      {state.badge}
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

function LockIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true" className="h-3.5 w-3.5">
      <rect x="5" y="11" width="14" height="10" rx="2" />
      <path strokeLinecap="round" d="M8 11V7a4 4 0 0 1 8 0v4" />
    </svg>
  )
}

function UnlockIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true" className="h-3.5 w-3.5">
      <rect x="5" y="11" width="14" height="10" rx="2" />
      <path strokeLinecap="round" d="M8 11V7a4 4 0 0 1 7.5-2" />
    </svg>
  )
}

function isSameAlertView(previous, next) {
  const a = previous.alert
  const b = next.alert
  return (
    previous.onBlockIp === next.onBlockIp &&
    previous.onUnblockIp === next.onUnblockIp &&
    a.ip === b.ip &&
    a.isActive === b.isActive &&
    a.isBlocked === b.isBlocked &&
    a.peakCount === b.peakCount &&
    a.firstSeenAt === b.firstSeenAt &&
    a.lastSeenAt === b.lastSeenAt &&
    a.vendors.join() === b.vendors.join()
  )
}

const AlertItem = memo(function AlertItem({ alert, onBlockIp, onUnblockIp }) {
  const stateKey = alertStateKey(alert)
  const state = ALERT_STATES[stateKey]
  const isActionable = stateKey === 'actionable'
  const disabledReasonId = useId()
  const disabledReason = alert.isBlocked ? ALREADY_BLOCKED_REASON : INACTIVE_BLOCK_REASON

  return (
    <li className={`min-w-0 rounded-md border px-3 py-2.5 ${STATE_TRANSITION} ${state.card}`}>
      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1.5">
        <Link
          to={`/logs?ip=${encodeURIComponent(alert.ip)}`}
          title={`${alert.ip} 관련 로그 상세 분석`}
          className={`min-w-0 break-all rounded font-mono text-sm font-semibold underline-offset-4 hover:underline ${STATE_TRANSITION} ${state.ipTone}`}
        >
          {alert.ip}
        </Link>
        <div className="flex shrink-0 items-center gap-1.5">
          <AlertStatusBadge state={state} />
          <span className={`rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold ${STATE_TRANSITION} ${state.badgeTone}`}>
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
      {alert.isBlocked && onUnblockIp ? (
        <button
          type="button"
          onClick={() => onUnblockIp(alert.ip)}
          aria-label={`${alert.ip} 차단 해제`}
          className={`${BUTTON_BASE} bg-slate-700 text-slate-100 hover:bg-slate-600 active:bg-slate-800`}
        >
          <UnlockIcon />
          <span className="truncate">차단 해제 (Unblock)</span>
        </button>
      ) : (
        <button
          type="button"
          onClick={() => onBlockIp(alert)}
          disabled={!isActionable}
          aria-label={alert.isBlocked ? `${alert.ip} 이미 차단됨` : `${alert.ip} 방화벽 차단`}
          aria-describedby={isActionable ? undefined : disabledReasonId}
          title={isActionable ? undefined : disabledReason}
          className={`${BUTTON_BASE} ${BUTTON_TONES[stateKey]}`}
        >
          {alert.isBlocked ? <LockIcon /> : <BlockIcon />}
          <span className="truncate">{alert.isBlocked ? '이미 차단됨 (Blocked)' : '방화벽 차단 (Block IP)'}</span>
        </button>
      )}
      {!isActionable && !(alert.isBlocked && onUnblockIp) && (
        <p id={disabledReasonId} className="sr-only">
          {disabledReason}
        </p>
      )}
    </li>
  )
}, isSameAlertView)

function CriticalAlertsPanel({ alerts, burstThreshold, onBlockIp, onUnblockIp }) {
  const activeCount = useMemo(() => alerts.filter(isActionableAlert).length, [alerts])
  const [unblockTarget, setUnblockTarget] = useState(null)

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
            <AlertItem
              key={alert.ip}
              alert={alert}
              onBlockIp={onBlockIp}
              onUnblockIp={onUnblockIp ? setUnblockTarget : undefined}
            />
          ))}
        </ul>
      ) : (
        <p className="px-4 py-8 text-center text-sm text-slate-500">탐지된 중요 위협이 없습니다.</p>
      )}
      {unblockTarget && (
        <ConfirmDialog
          title="차단 해제"
          description={`${unblockTarget}의 FortiGate 차단 정책을 해제합니다. 위협이 수집 윈도우에 남아 있으면 알람이 다시 Active로 돌아갑니다.`}
          confirmLabel="차단 해제 (Unblock)"
          pendingLabel="해제 중..."
          onConfirm={() => onUnblockIp(unblockTarget)}
          onClose={() => setUnblockTarget(null)}
        />
      )}
    </section>
  )
}

export default memo(CriticalAlertsPanel)
