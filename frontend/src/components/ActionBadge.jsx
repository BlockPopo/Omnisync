const THREAT_BADGE_ACTIONS = new Set(['blocked', 'dropped', 'denied', 'quarantined'])
const SAFE_BADGE_ACTIONS = new Set(['allowed', 'accepted', 'passed', 'delivered'])

function getActionBadgeStyle(action) {
  if (THREAT_BADGE_ACTIONS.has(action)) return 'bg-rose-500/10 text-rose-400 ring-rose-500/30'
  if (SAFE_BADGE_ACTIONS.has(action)) return 'bg-emerald-500/10 text-emerald-400 ring-emerald-500/30'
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

export default ActionBadge
