import {
  FALLBACK_GUIDE_AREA,
  GUIDE_AREA_LABELS,
  PHASE_LABELS,
  PRIORITY_LABELS,
  RISK_STYLES,
  describeEngine,
  formatClock,
  formatDateTime,
  sortGuideItems,
  toParagraphs,
} from '../utils/briefing.js'

const NOT_AVAILABLE = '확인 불가'

/*
 * Capture-safe layout rules (html-to-image renders through SVG foreignObject):
 * - every line height is an explicit integer px, so block tops/borders land on whole pixels;
 * - badges are fixed-height inline-blocks centred by line-height, never by flex;
 * - timeline dots/lines are absolutely positioned with px offsets, never %.
 */
const BODY_TEXT = 'break-words text-[13px] leading-[21px] text-slate-800'
const CAPTION_TEXT = 'text-[11px] leading-4'

const BADGE_BASE =
  'box-border inline-block h-6 whitespace-nowrap rounded border px-2 text-center align-middle text-[11px] font-semibold leading-[22px]'
const BADGE_TONES = {
  solid: 'border-slate-800 bg-slate-800 text-white',
  outline: 'border-slate-400 bg-white text-slate-700',
  CRITICAL: 'border-red-700 bg-red-50 text-red-800',
  HIGH: 'border-orange-600 bg-orange-50 text-orange-800',
  MEDIUM: 'border-amber-600 bg-amber-50 text-amber-800',
  LOW: 'border-emerald-600 bg-emerald-50 text-emerald-800',
}

const PRIORITY_PRINT_TONES = {
  HIGH: 'text-red-700',
  MEDIUM: 'text-amber-700',
  LOW: 'text-slate-500',
}

function Badge({ tone = 'solid', children }) {
  return <span className={`${BADGE_BASE} ${BADGE_TONES[tone]}`}>{children}</span>
}

/** Marks an element the PDF paginator may start a new page before; unmarked blocks stay glued to the one above. */
function BreakPoint({ enabled = true, className, children }) {
  return (
    <div data-pdf-break={enabled ? 'true' : undefined} className={className}>
      {children}
    </div>
  )
}

function MetaCell({ label, wide = false, children }) {
  return (
    <div className={`flex border-b border-r border-slate-300 ${wide ? 'col-span-2' : ''}`}>
      <dt className="w-36 shrink-0 bg-slate-100 px-3 py-2 text-xs font-semibold leading-[18px] text-slate-600">{label}</dt>
      <dd className="min-w-0 flex-1 break-words px-3 py-2 text-[13px] leading-[18px] text-slate-900">{children}</dd>
    </div>
  )
}

function SoarStatus({ isIpBlocked }) {
  return isIpBlocked ? (
    <>
      <span className="font-bold text-emerald-700">차단 적용됨</span> · 방화벽 차단 목록에 등록되어 해당 IP의 접근이 차단 중입니다.
    </>
  ) : (
    <>
      <span className="font-bold text-amber-700">미적용</span> · 해당 IP는 아직 방화벽 차단 목록에 등록되지 않았습니다.
    </>
  )
}

function EngineSummary({ engine }) {
  return (
    <>
      <span className="font-bold">{engine.kind}</span> · {engine.name}
      {engine.model && <span className="font-mono text-xs"> ({engine.model})</span>}
      {engine.safeguard && <span className="text-slate-600"> — {engine.safeguard}</span>}
    </>
  )
}

function CorrelationScope({ context }) {
  const lastSeen = context.last_seen && formatDateTime(context.last_seen)
  return (
    <>
      연관 로그 {context.event_count}건 ({context.vendors?.join(', ') || NOT_AVAILABLE}) · 최근 {context.window_minutes}분 기준
      {lastSeen && <span className="text-slate-600"> · 마지막 관측 {lastSeen}</span>}
    </>
  )
}

function ReportHeader({ log, briefing, context, engine, isIpBlocked, generatedAt }) {
  const occurredAt = formatDateTime(context?.first_seen) ?? formatDateTime(log.Timestamp) ?? NOT_AVAILABLE
  const riskLabel = RISK_STYLES[briefing.risk_level]?.label ?? briefing.risk_level

  return (
    <header>
      <div className="flex items-start justify-between gap-4 border-b-4 border-slate-900 pb-4">
        <div>
          <p className={`${CAPTION_TEXT} font-semibold uppercase tracking-[0.2em] text-slate-500`}>
            OmniSync SOC · Incident Analysis Report
          </p>
          <h1 className="mt-1.5 text-3xl font-extrabold leading-[40px] text-slate-900">OmniSync 침해사고 분석 보고서</h1>
        </div>
        <span className="box-border inline-block h-7 shrink-0 whitespace-nowrap rounded border border-slate-800 px-2.5 text-center text-[11px] font-bold leading-[26px] tracking-widest text-slate-800">
          대외비 · CONFIDENTIAL
        </span>
      </div>

      <dl className="mt-5 grid grid-cols-2 border-l border-t border-slate-300">
        <MetaCell label="사고 발생 일시">{occurredAt}</MetaCell>
        <MetaCell label="대상(공격자) IP">
          <span className="font-mono font-bold">{log.Source_IP ?? NOT_AVAILABLE}</span>
        </MetaCell>
        <MetaCell label="사용된 분석 엔진" wide>
          <EngineSummary engine={engine} />
        </MetaCell>
        <MetaCell label="방화벽 차단(SOAR)">
          <SoarStatus isIpBlocked={isIpBlocked} />
        </MetaCell>
        <MetaCell label="위험도">
          <Badge tone={briefing.risk_level}>
            {riskLabel} · {briefing.risk_level}
          </Badge>
        </MetaCell>
        <MetaCell label="분석 대상 이벤트">
          <span className="font-mono text-xs">{log.Event_ID ?? NOT_AVAILABLE}</span> · {log.Vendor ?? NOT_AVAILABLE}
        </MetaCell>
        <MetaCell label="보고서 생성 일시">{formatDateTime(generatedAt.toISOString())}</MetaCell>
        {context && (
          <MetaCell label="연관 분석 범위" wide>
            <CorrelationScope context={context} />
          </MetaCell>
        )}
      </dl>
    </header>
  )
}

function Section({ index, title, caption, children }) {
  return (
    <section className="mt-8">
      <BreakPoint className="flex flex-wrap items-baseline gap-x-2.5 border-b-2 border-slate-800 pb-1.5">
        <span className="font-mono text-sm font-bold leading-6 text-slate-500">{String(index).padStart(2, '0')}</span>
        <h2 className="text-lg font-bold leading-7 text-slate-900">{title}</h2>
        <span className={`${CAPTION_TEXT} text-slate-500`}>{caption}</span>
      </BreakPoint>
      <div className="mt-4 space-y-4">{children}</div>
    </section>
  )
}

/** The title is pinned to the first item so a heading never ends a page on its own. */
function Field({ title, breakBefore = true, children }) {
  return (
    <div>
      <BreakPoint enabled={breakBefore}>
        <h3 className={`mb-1.5 ${CAPTION_TEXT} font-bold uppercase tracking-wider text-slate-500`}>{title}</h3>
      </BreakPoint>
      {children}
    </div>
  )
}

function Paragraph({ breakBefore = true, children }) {
  return (
    <BreakPoint enabled={breakBefore}>
      <p className={BODY_TEXT}>{children}</p>
    </BreakPoint>
  )
}

function NumberBullet({ number }) {
  return (
    <span className="box-border inline-block h-[21px] w-[21px] shrink-0 rounded-full bg-slate-800 text-center text-[11px] font-bold leading-[21px] text-white">
      {number}
    </span>
  )
}

function DetectionSummary({ briefing }) {
  return (
    <>
      <Field title="공격 의도 (Intent)" breakBefore={false}>
        <div className="border-l-4 border-slate-800 bg-slate-50 px-4 py-3">
          <Paragraph breakBefore={false}>{briefing.intent}</Paragraph>
        </div>
      </Field>
      <Field title="위험성 (Risk)">
        <Paragraph breakBefore={false}>{briefing.risk_summary}</Paragraph>
      </Field>
      <Field title="즉각 조치 방안 (Immediate Actions)">
        <ol>
          {briefing.immediate_actions.map((action, index) => (
            <BreakPoint key={index} enabled={index > 0} className="flex gap-2.5 pb-2">
              <NumberBullet number={index + 1} />
              <span className={`min-w-0 ${BODY_TEXT}`}>{action}</span>
            </BreakPoint>
          ))}
        </ol>
      </Field>
    </>
  )
}

function TimelineRail({ isFirst, isLast }) {
  const lineSpan = isLast ? 'top-0 h-[12px]' : isFirst ? 'top-[12px] bottom-0' : 'top-0 bottom-0'
  return (
    <>
      {!(isFirst && isLast) && <span aria-hidden="true" className={`absolute left-[5px] w-0.5 bg-slate-300 ${lineSpan}`} />}
      <span aria-hidden="true" className="absolute left-0 top-[6px] h-3 w-3 rounded-full bg-slate-800" />
    </>
  )
}

function StageTimeline({ stages }) {
  return (
    <ol>
      {stages.map((stage, index) => {
        const isFirst = index === 0
        const isLast = index === stages.length - 1
        return (
          <BreakPoint key={index} enabled={!isFirst} className="relative pl-7">
            <TimelineRail isFirst={isFirst} isLast={isLast} />
            <div className={`min-w-0 space-y-2 ${isLast ? '' : 'pb-4'}`}>
              <div className="flex flex-wrap gap-1.5">
                <span className="inline-block h-6 font-mono text-[11px] font-bold leading-6 text-slate-500">STEP {index + 1}</span>
                <Badge>{PHASE_LABELS[stage.phase] ?? stage.phase}</Badge>
                <Badge tone="outline">{stage.vendor}</Badge>
              </div>
              <p className="break-all rounded border border-slate-300 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] leading-[18px] text-slate-700">
                {stage.evidence}
              </p>
              <p className={BODY_TEXT}>{stage.assessment}</p>
            </div>
          </BreakPoint>
        )
      })}
    </ol>
  )
}

function KillChainAnalysis({ briefing }) {
  const paragraphs = toParagraphs(briefing.kill_chain_story)
  const stages = Array.isArray(briefing.kill_chain_stages) ? briefing.kill_chain_stages : []

  return (
    <>
      <Field title="공격 스토리 (Attack Story)" breakBefore={false}>
        <div className="space-y-2 border-l-4 border-slate-800 bg-slate-50 px-4 py-3">
          {paragraphs.map((paragraph, index) => (
            <Paragraph key={index} breakBefore={index > 0}>
              {paragraph}
            </Paragraph>
          ))}
        </div>
      </Field>
      {stages.length > 0 && (
        <Field title="침투 타임라인 (Kill-Chain Timeline)">
          <StageTimeline stages={stages} />
        </Field>
      )}
    </>
  )
}

function GuideItems({ items }) {
  return (
    <ul className="space-y-3">
      {sortGuideItems(items).map((item, index) => {
        const areaLabel = GUIDE_AREA_LABELS[item.area] ?? GUIDE_AREA_LABELS[FALLBACK_GUIDE_AREA]
        return (
          <BreakPoint key={index} enabled={index > 0} className="rounded border border-slate-300 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Badge>{areaLabel}</Badge>
              {PRIORITY_LABELS[item.priority] && (
                <span className={`text-[11px] font-bold leading-6 ${PRIORITY_PRINT_TONES[item.priority]}`}>
                  {PRIORITY_LABELS[item.priority]}
                </span>
              )}
            </div>
            <div className="mt-2.5">
              <h4 className={`${CAPTION_TEXT} font-bold uppercase tracking-wider text-red-700`}>취약점 · 설정 미비</h4>
              <p className={`mt-1 ${BODY_TEXT}`}>{item.vulnerability}</p>
            </div>
            <div className="mt-2.5 border-l-4 border-emerald-600 bg-emerald-50 px-3 py-2">
              <h4 className={`${CAPTION_TEXT} font-bold uppercase tracking-wider text-emerald-800`}>적용할 조치</h4>
              <p className="mt-1 break-words text-[13px] leading-[21px] text-slate-900">{item.recommendation}</p>
            </div>
          </BreakPoint>
        )
      })}
    </ul>
  )
}

function ApprovalFooter() {
  return (
    <BreakPoint className="mt-10">
      <div className="grid grid-cols-3 border-l border-t border-slate-300 text-center text-xs">
        {['작성 (SOC 분석가)', '검토 (보안 책임자)', '승인 (CISO)'].map((role) => (
          <div key={role} className="border-b border-r border-slate-300">
            <p className="bg-slate-100 py-1.5 font-semibold leading-[18px] text-slate-600">{role}</p>
            <p className="h-14" />
          </div>
        ))}
      </div>
      <p className={`mt-4 ${CAPTION_TEXT} text-slate-500`}>
        본 문서는 OmniSync가 수집·정규화한 이기종 보안 로그를 바탕으로 AI가 자동 생성한 참고용 분석 보고서입니다. 최종 대응 판단과
        방화벽·서버 설정 변경은 관제 분석가와 인프라 관리자가 검증한 뒤 수행해야 합니다.
      </p>
    </BreakPoint>
  )
}

function killChainCaption(context) {
  const range =
    context?.first_seen && context?.last_seen
      ? ` (${formatClock(context.first_seen) ?? ''} ~ ${formatClock(context.last_seen) ?? ''})`
      : ''
  return `Kill-Chain Correlation · 전 벤더 로그를 시간순으로 엮은 침투 시나리오${range}`
}

/**
 * Print-oriented (white, A4-width) rendition of the AI briefing. Mounted off-screen only while a PDF is being exported;
 * the exporter paginates it at the `data-pdf-break` markers.
 */
function IncidentReportDocument({ log, briefing, context, provider, model, maskedItemCount, isIpBlocked, generatedAt }) {
  const engine = describeEngine({ provider, model, maskedItemCount })
  const guideItems = Array.isArray(briefing.infrastructure_guide) ? briefing.infrastructure_guide : []
  const hasKillChain = typeof briefing.kill_chain_story === 'string' && briefing.kill_chain_story.trim() !== ''
  const guideSectionNumber = hasKillChain ? 3 : 2

  return (
    <div className="box-border w-[794px] bg-white px-12 pb-1 font-report text-slate-900">
      <ReportHeader
        log={log}
        briefing={briefing}
        context={context}
        engine={engine}
        isIpBlocked={isIpBlocked}
        generatedAt={generatedAt}
      />

      <Section index={1} title="탐지 요약" caption="Detection Summary · 의도·위험성·즉각 조치">
        <DetectionSummary briefing={briefing} />
      </Section>

      {hasKillChain && (
        <Section index={2} title="킬체인 연관 분석" caption={killChainCaption(context)}>
          <KillChainAnalysis briefing={briefing} />
        </Section>
      )}

      {guideItems.length > 0 && (
        <Section
          index={guideSectionNumber}
          title="인프라 조치 가이드"
          caption="Root-Cause Remediation · 방화벽·웹 서버·이메일 근본 취약점 조치"
        >
          <GuideItems items={guideItems} />
        </Section>
      )}

      <ApprovalFooter />
    </div>
  )
}

export default IncidentReportDocument
