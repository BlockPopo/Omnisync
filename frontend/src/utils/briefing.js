export const RISK_STYLES = {
  CRITICAL: { label: '치명적', tone: 'bg-rose-500/15 text-rose-300 ring-rose-500/40' },
  HIGH: { label: '높음', tone: 'bg-orange-500/15 text-orange-300 ring-orange-500/40' },
  MEDIUM: { label: '보통', tone: 'bg-amber-500/15 text-amber-300 ring-amber-500/40' },
  LOW: { label: '낮음', tone: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40' },
}

export const PHASE_LABELS = {
  RECONNAISSANCE: '정찰',
  INITIAL_ACCESS: '초기 침투',
  EXECUTION: '실행',
  PERSISTENCE: '지속성 확보',
  PRIVILEGE_ESCALATION: '권한 상승',
  DEFENSE_EVASION: '방어 회피',
  CREDENTIAL_ACCESS: '자격 증명 탈취',
  DISCOVERY: '내부 탐색',
  LATERAL_MOVEMENT: '내부 이동',
  COLLECTION: '정보 수집',
  COMMAND_AND_CONTROL: 'C2 통신',
  EXFILTRATION: '데이터 유출',
  IMPACT: '영향·파괴',
}

export const GUIDE_AREA_LABELS = {
  FIREWALL: '방화벽 정책',
  WEB_SERVER: '웹 서버 설정',
  EMAIL: '이메일 보안',
  ENDPOINT: '엔드포인트',
  GENERAL: '일반 보안',
}
export const FALLBACK_GUIDE_AREA = 'GENERAL'

export const PRIORITY_LABELS = {
  HIGH: '우선순위 높음',
  MEDIUM: '우선순위 보통',
  LOW: '우선순위 낮음',
}
const PRIORITY_RANKS = { HIGH: 0, MEDIUM: 1, LOW: 2 }
const FALLBACK_PRIORITY_RANK = 3

export const HYBRID_ENGINE_KIND = '하이브리드'
export const HYBRID_ENGINE_NAME = 'Gemini 마스킹 추론 + Ollama 로컬 융합'
export const HYBRID_FALLBACK_LABEL = '하이브리드 폴백 · Ollama 로컬 단독 (Gemini 사용 불가)'

const ENGINE_PROFILES = {
  gemini: {
    kind: 'Cloud',
    name: 'Google Gemini',
    safeguard: (maskedItemCount) =>
      maskedItemCount > 0 ? `민감 정보 ${maskedItemCount}건 마스킹 후 전송` : '민감 정보 마스킹 적용',
  },
  ollama: {
    kind: 'Local',
    name: 'Ollama',
    safeguard: () => '폐쇄망 처리 · 외부 전송 없음',
  },
  hybrid: {
    kind: HYBRID_ENGINE_KIND,
    name: HYBRID_ENGINE_NAME,
    safeguard: (maskedItemCount) =>
      maskedItemCount > 0
        ? `Gemini에는 민감 정보 ${maskedItemCount}건을 마스킹해 전송 · 원본은 로컬 Ollama에서만 처리`
        : 'Gemini에는 마스킹한 데이터만 전송 · 원본은 로컬 Ollama에서만 처리',
  },
  hybrid_fallback: {
    kind: '하이브리드(폴백)',
    name: 'Ollama 로컬 단독 분석 (Gemini 사용 불가)',
    safeguard: () => '폐쇄망 처리 · 외부 전송 없음',
  },
}

const DATE_TIME_FORMAT = {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
}
const UNSAFE_FILE_NAME_CHARACTERS = /[^0-9A-Za-z.-]/g
const REPORT_FILE_PREFIX = 'OmniSync_Incident_Report'
const UNKNOWN_IP_LABEL = 'unknown'

/** Minimum shape the report needs; the kill-chain and remediation sections are optional and render only when present. */
export function isValidBriefing(briefing) {
  return (
    typeof briefing?.intent === 'string' &&
    typeof briefing.risk_summary === 'string' &&
    briefing.risk_level in RISK_STYLES &&
    Array.isArray(briefing.immediate_actions)
  )
}

export function toParagraphs(text) {
  return typeof text === 'string' ? text.split(/\n+/).filter((paragraph) => paragraph.trim()) : []
}

export function sortGuideItems(items) {
  return [...items].sort(
    (a, b) => (PRIORITY_RANKS[a.priority] ?? FALLBACK_PRIORITY_RANK) - (PRIORITY_RANKS[b.priority] ?? FALLBACK_PRIORITY_RANK),
  )
}

function parseTimestamp(isoTimestamp) {
  const date = new Date(isoTimestamp)
  return Number.isNaN(date.getTime()) ? null : date
}

export function formatClock(isoTimestamp) {
  return parseTimestamp(isoTimestamp)?.toLocaleTimeString('ko-KR', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }) ?? null
}

export function formatDateTime(isoTimestamp) {
  return parseTimestamp(isoTimestamp)?.toLocaleString('ko-KR', DATE_TIME_FORMAT) ?? null
}

/** `kind` is the Cloud/Local deployment class; `safeguard` states how data left (or did not leave) the network. */
export function describeEngine({ provider, model, maskedItemCount = 0 }) {
  const profile = ENGINE_PROFILES[provider]
  if (!profile) return { kind: '미확인', name: '알 수 없는 엔진', model: model ?? null, safeguard: null }
  return { kind: profile.kind, name: profile.name, model: model ?? null, safeguard: profile.safeguard(maskedItemCount) }
}

function toSafeFileSegment(value) {
  return String(value ?? '').replace(UNSAFE_FILE_NAME_CHARACTERS, '-').replace(/^[-.]+|[-.]+$/g, '')
}

/** `YYYYMMDD-HHmmss` in local time: sortable in a file manager and free of ':' (invalid on Windows). */
function formatFileTimestamp(date) {
  const pad = (value) => String(value).padStart(2, '0')
  const day = `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}`
  const time = `${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`
  return `${day}-${time}`
}

/**
 * `OmniSync_Incident_Report_<ip>_<YYYYMMDD-HHmmss>_<eventId>.pdf`
 * The timestamp keeps repeated downloads from overwriting each other, and the event id ties a report to the log
 * it was generated from, so different attacks by the same IP stay distinguishable. IPv6 colons are replaced.
 */
export function buildReportFileName({ attackerIp, eventId, generatedAt = new Date() }) {
  const segments = [
    REPORT_FILE_PREFIX,
    toSafeFileSegment(attackerIp) || UNKNOWN_IP_LABEL,
    formatFileTimestamp(generatedAt),
    toSafeFileSegment(eventId),
  ]
  return `${segments.filter(Boolean).join('_')}.pdf`
}
