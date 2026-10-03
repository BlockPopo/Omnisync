import { NavLink } from 'react-router-dom'
import { formatReplayTime } from '../utils/replayTime.js'

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', caption: '오버뷰', end: true },
  { to: '/logs', label: 'Threat Logs', caption: '로그 상세 분석' },
  { to: '/soar', label: 'SOAR Playbooks', caption: '대응 이력', badgeKey: 'activeAlerts' },
  { to: '/settings', label: 'Settings', caption: '설정' },
]

function navLinkClassName({ isActive }) {
  const stateStyle = isActive
    ? 'border-cyan-400 text-cyan-300'
    : 'border-transparent text-slate-400 hover:border-slate-600 hover:text-slate-200'
  return `relative flex h-full shrink-0 items-center gap-2 whitespace-nowrap border-b-2 px-3 text-sm font-medium transition-colors duration-200 lg:px-4 ${stateStyle}`
}

function SyncStatus({ lastSyncedAt, error }) {
  if (error) {
    return (
      <span className="flex max-w-xs items-center gap-2 text-xs text-rose-400" title={error}>
        <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-rose-500" />
        <span className="truncate">연결 끊김 · 재시도 중 ({error})</span>
      </span>
    )
  }

  return (
    <span className="flex items-center gap-2 whitespace-nowrap text-xs text-slate-500">
      <span aria-hidden="true" className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-emerald-400" />
      {lastSyncedAt ? `실시간 동기화 · ${formatReplayTime(lastSyncedAt)}` : '연결 중...'}
    </span>
  )
}

function NavBadge({ count }) {
  if (!count) return null
  return (
    <span className="rounded-full bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
      {count}
      <span className="sr-only">건의 활성 알람</span>
    </span>
  )
}

function GlobalNav({ badges, lastSyncedAt, error }) {
  return (
    <header className="sticky top-0 z-30 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
      <div className="flex h-14 items-stretch gap-3 px-4 sm:gap-6 sm:px-6 lg:gap-8 lg:px-8">
        <div className="flex shrink-0 items-center gap-2">
          <span aria-hidden="true" className="h-2.5 w-2.5 rotate-45 rounded-sm bg-cyan-400" />
          <h1 className="whitespace-nowrap text-lg font-bold tracking-tight text-cyan-400">OmniSync</h1>
          <span className="hidden whitespace-nowrap text-xs text-slate-500 2xl:inline">Next-Gen SOC</span>
        </div>

        <nav aria-label="주 메뉴" className="min-w-0 flex-1">
          <ul className="scrollbar-none relative flex h-full items-stretch overflow-x-auto overscroll-x-contain">
            {NAV_ITEMS.map((item) => (
              <li key={item.to} className="shrink-0">
                <NavLink to={item.to} end={item.end} className={navLinkClassName}>
                  <span>{item.label}</span>
                  <span className="hidden text-xs font-normal text-slate-500 xl:inline">({item.caption})</span>
                  {item.badgeKey && <NavBadge count={badges[item.badgeKey]} />}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>

        <div className="hidden shrink-0 items-center lg:flex">
          <SyncStatus lastSyncedAt={lastSyncedAt} error={error} />
        </div>
      </div>
    </header>
  )
}

export default GlobalNav
