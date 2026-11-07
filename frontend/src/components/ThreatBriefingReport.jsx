import { useId, useState } from 'react'
import { RISK_STYLES } from '../utils/briefing.js'

const PHASE_LABELS = {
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

const GUIDE_AREA_STYLES = {
  FIREWALL: { label: '방화벽 정책', tone: 'bg-orange-500/15 text-orange-300 ring-orange-500/40' },
  WEB_SERVER: { label: '웹 서버 설정', tone: 'bg-cyan-500/15 text-cyan-300 ring-cyan-500/40' },
  EMAIL: { label: '이메일 보안', tone: 'bg-fuchsia-500/15 text-fuchsia-300 ring-fuchsia-500/40' },
  ENDPOINT: { label: '엔드포인트', tone: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40' },
  GENERAL: { label: '일반 보안', tone: 'bg-slate-500/20 text-slate-300 ring-slate-500/40' },
}
const FALLBACK_AREA_STYLE = GUIDE_AREA_STYLES.GENERAL

const PRIORITY_STYLES = {
  HIGH: { label: '우선순위 높음', rank: 0, tone: 'text-rose-300' },
  MEDIUM: { label: '우선순위 보통', rank: 1, tone: 'text-amber-300' },
  LOW: { label: '우선순위 낮음', rank: 2, tone: 'text-slate-400' },
}
const FALLBACK_PRIORITY_RANK = 3

const SECTION_ACCENTS = {
  rose: { border: 'border-rose-500/30', heading: 'text-rose-300', index: 'bg-rose-500/15 text-rose-300' },
  violet: { border: 'border-violet-500/30', heading: 'text-violet-300', index: 'bg-violet-500/15 text-violet-300' },
  emerald: { border: 'border-emerald-500/30', heading: 'text-emerald-300', index: 'bg-emerald-500/15 text-emerald-300' },
}

function formatClock(isoTimestamp) {
  const date = new Date(isoTimestamp)
  return Number.isNaN(date.getTime())
    ? null
    : date.toLocaleTimeString('ko-KR', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

function toParagraphs(text) {
  return typeof text === 'string' ? text.split(/\n+/).filter((paragraph) => paragraph.trim()) : []
}

function sortGuideItems(items) {
  return [...items].sort(
    (a, b) => (PRIORITY_STYLES[a.priority]?.rank ?? FALLBACK_PRIORITY_RANK) - (PRIORITY_STYLES[b.priority]?.rank ?? FALLBACK_PRIORITY_RANK),
  )
}

function Chip({ children, className = 'bg-slate-800 text-slate-300' }) {
  return <span className={`rounded-md px-2 py-0.5 text-[11px] font-medium ${className}`}>{children}</span>
}

function Chevron({ isOpen }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      aria-hidden="true"
      className={`h-4 w-4 shrink-0 text-slate-500 transition-transform duration-200 ${isOpen ? 'rotate-180' : ''}`}
    >
      <path strokeLinecap="round" strokeLinejoin="round" d="M6 9l6 6 6-6" />
    </svg>
  )
}

function ReportSection({ index, title, caption, accent, count, children }) {
  const [isOpen, setIsOpen] = useState(true)
  const bodyId = useId()
  const style = SECTION_ACCENTS[accent]

  return (
    <section className={`overflow-hidden rounded-lg border bg-slate-950/60 ${style.border}`}>
      <h4>
        <button
          type="button"
          onClick={() => setIsOpen((open) => !open)}
          aria-expanded={isOpen}
          aria-controls={bodyId}
          className="flex w-full items-center gap-3 px-4 py-3 text-left transition-colors duration-200 hover:bg-slate-800/40"
        >
          <span className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full font-mono text-xs font-bold ${style.index}`}>
            {index}
          </span>
          <span className="min-w-0 flex-1">
            <span className={`block text-sm font-semibold ${style.heading}`}>{title}</span>
            <span className="block text-[11px] font-normal text-slate-500">{caption}</span>
          </span>
          {count > 0 && <Chip>{count}건</Chip>}
          <Chevron isOpen={isOpen} />
        </button>
      </h4>
      {isOpen && (
        <div id={bodyId} className="space-y-4 border-t border-slate-800 px-4 py-4">
          {children}
        </div>
      )}
    </section>
  )
}

function Field({ title, children }) {
  return (
    <div className="space-y-1.5">
      <h5 className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">{title}</h5>
      {children}
    </div>
  )
}

function DetectionSummary({ briefing }) {
  return (
    <>
      <Field title="공격 의도 (Intent)">
        <p className="break-words text-sm leading-relaxed text-slate-200">{briefing.intent}</p>
      </Field>
      <Field title="위험성 (Risk)">
        <p className="break-words text-sm leading-relaxed text-slate-200">{briefing.risk_summary}</p>
      </Field>
      <Field title="즉각 조치 방안 (Actions)">
        <ol className="space-y-1.5">
          {briefing.immediate_actions.map((action, index) => (
            <li key={index} className="flex gap-2 text-sm leading-relaxed text-slate-200">
              <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyan-500/15 font-mono text-[11px] font-semibold text-cyan-300">
                {index + 1}
              </span>
              <span className="min-w-0 break-words">{action}</span>
            </li>
          ))}
        </ol>
      </Field>
    </>
  )
}

function EvidenceScope({ context }) {
  if (!context) return null
  const firstSeen = context.first_seen && formatClock(context.first_seen)
  const lastSeen = context.last_seen && formatClock(context.last_seen)
  return (
    <div className="flex flex-wrap items-center gap-1.5 rounded-md bg-slate-900 px-3 py-2 text-[11px] text-slate-400">
      <span className="font-semibold text-slate-300">분석 근거</span>
      <Chip className="bg-violet-500/15 text-violet-300">연관 로그 {context.event_count}건</Chip>
      {context.vendors?.map((vendor) => (
        <Chip key={vendor}>{vendor}</Chip>
      ))}
      {firstSeen && lastSeen && (
        <span className="font-mono">
          {firstSeen} ~ {lastSeen} (최근 {context.window_minutes}분 기준)
        </span>
      )}
    </div>
  )
}

function KillChainStages({ stages }) {
  return (
    <ol className="relative ml-1.5 space-y-4 border-l border-slate-700 pl-5">
      {stages.map((stage, index) => (
        <li key={index} className="relative space-y-1.5">
          <span
            aria-hidden="true"
            className="absolute -left-[1.6rem] top-1.5 h-2.5 w-2.5 rounded-full bg-violet-400 ring-4 ring-slate-950"
          />
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-mono text-[11px] text-slate-500">STEP {index + 1}</span>
            <Chip className="bg-violet-500/15 text-violet-300">{PHASE_LABELS[stage.phase] ?? stage.phase}</Chip>
            <Chip>{stage.vendor}</Chip>
          </div>
          <p className="break-all rounded border border-slate-800 bg-slate-900 px-2.5 py-1.5 font-mono text-xs leading-relaxed text-slate-300">
            {stage.evidence}
          </p>
          <p className="break-words text-sm leading-relaxed text-slate-200">{stage.assessment}</p>
        </li>
      ))}
    </ol>
  )
}

function KillChainAnalysis({ briefing, context }) {
  const stages = Array.isArray(briefing.kill_chain_stages) ? briefing.kill_chain_stages : []
  return (
    <>
      <EvidenceScope context={context} />
      <Field title="공격 스토리 (Attack Story)">
        <div className="space-y-2 rounded-md border-l-2 border-violet-500/60 bg-violet-950/20 px-3 py-2.5">
          {toParagraphs(briefing.kill_chain_story).map((paragraph, index) => (
            <p key={index} className="break-words text-sm leading-relaxed text-slate-200">
              {paragraph}
            </p>
          ))}
        </div>
      </Field>
      {stages.length > 0 && (
        <Field title="단계별 침투 경로 (Kill-Chain Stages)">
          <KillChainStages stages={stages} />
        </Field>
      )}
    </>
  )
}

function GuideCard({ item }) {
  const area = GUIDE_AREA_STYLES[item.area] ?? FALLBACK_AREA_STYLE
  const priority = PRIORITY_STYLES[item.priority]
  return (
    <li className="space-y-2.5 rounded-lg border border-slate-800 bg-slate-900/70 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className={`rounded-md px-2 py-0.5 text-xs font-bold ring-1 ring-inset ${area.tone}`}>{area.label}</span>
        {priority && <span className={`text-[11px] font-semibold ${priority.tone}`}>{priority.label}</span>}
      </div>
      <div className="space-y-1">
        <h5 className="text-[11px] font-semibold uppercase tracking-wider text-rose-300/80">취약점 · 설정 미비</h5>
        <p className="break-words text-sm leading-relaxed text-slate-300">{item.vulnerability}</p>
      </div>
      <div className="space-y-1 rounded-md border-l-2 border-emerald-500/60 bg-emerald-950/20 px-3 py-2">
        <h5 className="text-[11px] font-semibold uppercase tracking-wider text-emerald-300/80">적용할 조치</h5>
        <p className="break-words text-sm leading-relaxed text-slate-100">{item.recommendation}</p>
      </div>
    </li>
  )
}

function InfrastructureGuide({ items }) {
  return (
    <ul className="space-y-3">
      {sortGuideItems(items).map((item, index) => (
        <GuideCard key={index} item={item} />
      ))}
    </ul>
  )
}

function EngineBadge({ provider, maskedItemCount }) {
  if (provider === 'ollama') return <Chip className="bg-cyan-500/10 text-cyan-300">로컬 LLM · 외부 전송 없음</Chip>
  if (provider === 'gemini') {
    const maskedLabel = maskedItemCount > 0 ? `민감 정보 ${maskedItemCount}건 마스킹` : '마스킹 적용'
    return <Chip className="bg-emerald-500/10 text-emerald-300">클라우드 · {maskedLabel}</Chip>
  }
  return null
}

function BriefingReport({ briefing, context, model, provider, maskedItemCount, cached }) {
  const risk = RISK_STYLES[briefing.risk_level]
  const hasKillChain = typeof briefing.kill_chain_story === 'string' && briefing.kill_chain_story.trim() !== ''
  const guideItems = Array.isArray(briefing.infrastructure_guide) ? briefing.infrastructure_guide : []
  const stageCount = Array.isArray(briefing.kill_chain_stages) ? briefing.kill_chain_stages.length : 0

  return (
    <article className="animate-fade-in space-y-3 rounded-lg border border-violet-500/40 bg-gradient-to-br from-violet-950/50 via-slate-950 to-slate-950 p-4 shadow-lg shadow-violet-950/40">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-sm font-semibold text-violet-200">✨ AI 위협 분석 리포트</span>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className={`rounded-md px-2 py-0.5 text-xs font-bold ring-1 ring-inset ${risk.tone}`}>
            위험도 {risk.label} · {briefing.risk_level}
          </span>
          <EngineBadge provider={provider} maskedItemCount={maskedItemCount} />
          <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-400">{model}</span>
          {cached && <span className="rounded-md bg-slate-800 px-2 py-0.5 text-[11px] text-slate-500">캐시됨</span>}
        </div>
      </header>

      <ReportSection index={1} title="탐지 요약" caption="Detection Summary · 의도·위험성·즉각 조치" accent="rose">
        <DetectionSummary briefing={briefing} />
      </ReportSection>

      {hasKillChain && (
        <ReportSection
          index={2}
          title="킬체인 연관 분석"
          caption="Kill-Chain Correlation · 모든 벤더 로그를 시간순으로 엮은 침투 시나리오"
          accent="violet"
          count={stageCount}
        >
          <KillChainAnalysis briefing={briefing} context={context} />
        </ReportSection>
      )}

      {guideItems.length > 0 && (
        <ReportSection
          index={3}
          title="인프라 조치 가이드"
          caption="Root-Cause Remediation · 방화벽·웹 서버·이메일 등 근본 취약점 패치와 설정"
          accent="emerald"
          count={guideItems.length}
        >
          <InfrastructureGuide items={guideItems} />
        </ReportSection>
      )}

      <p className="border-t border-slate-800 pt-3 text-[11px] text-slate-500">
        AI가 생성한 참고용 분석입니다. 최종 대응 판단과 설정 변경은 관제 분석가·인프라 관리자가 검증 후 수행하세요.
      </p>
    </article>
  )
}

export default BriefingReport
