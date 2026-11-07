export const RISK_STYLES = {
  CRITICAL: { label: '치명적', tone: 'bg-rose-500/15 text-rose-300 ring-rose-500/40' },
  HIGH: { label: '높음', tone: 'bg-orange-500/15 text-orange-300 ring-orange-500/40' },
  MEDIUM: { label: '보통', tone: 'bg-amber-500/15 text-amber-300 ring-amber-500/40' },
  LOW: { label: '낮음', tone: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40' },
}

/** Minimum shape the report needs; the kill-chain and remediation sections are optional and render only when present. */
export function isValidBriefing(briefing) {
  return (
    typeof briefing?.intent === 'string' &&
    typeof briefing.risk_summary === 'string' &&
    briefing.risk_level in RISK_STYLES &&
    Array.isArray(briefing.immediate_actions)
  )
}
