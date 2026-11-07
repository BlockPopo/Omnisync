import { useCallback, useEffect, useRef, useState } from 'react'
import { fetchThreatAnalysis, postThreatAnalysis } from '../api/omnisyncApi.js'

const RISK_STYLES = {
  CRITICAL: { label: '치명적', tone: 'bg-rose-500/15 text-rose-300 ring-rose-500/40' },
  HIGH: { label: '높음', tone: 'bg-orange-500/15 text-orange-300 ring-orange-500/40' },
  MEDIUM: { label: '보통', tone: 'bg-amber-500/15 text-amber-300 ring-amber-500/40' },
  LOW: { label: '낮음', tone: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40' },
}
const INVALID_RESPONSE_MESSAGE = 'AI 분석 결과 형식이 올바르지 않습니다.'
const STILL_PENDING_MESSAGE = 'AI 분석이 지연되고 있습니다. 잠시 후 다시 시도하세요.'
const PENDING_STATUS = 'pending'
const POLL_INTERVAL_MS = 1500
const POLL_TIMEOUT_MS = 120_000
const MAX_CONSECUTIVE_NETWORK_FAILURES = 3

function abortableDelay(ms, signal) {
  return new Promise((resolve, reject) => {
    const abort = () => {
      clearTimeout(timer)
      reject(new DOMException('Aborted', 'AbortError'))
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', abort)
      resolve()
    }, ms)
    if (signal.aborted) abort()
    else signal.addEventListener('abort', abort, { once: true })
  })
}

/** Slow Path: the server answered "in progress"; poll until the background Gemini analysis finishes. */
async function waitForBriefing(payloadHash, signal) {
  const deadline = Date.now() + POLL_TIMEOUT_MS
  let networkFailures = 0

  while (Date.now() < deadline) {
    await abortableDelay(POLL_INTERVAL_MS, signal)
    try {
      const result = await fetchThreatAnalysis(payloadHash, signal)
      if (result?.status !== PENDING_STATUS) return result
      networkFailures = 0
    } catch (error) {
      const isFinalError = error.name === 'AbortError' || error.status !== undefined
      if (isFinalError || ++networkFailures >= MAX_CONSECUTIVE_NETWORK_FAILURES) throw error
    }
  }
  throw new Error(STILL_PENDING_MESSAGE)
}

function isValidBriefing(briefing) {
  return (
    typeof briefing?.intent === 'string' &&
    typeof briefing.risk_summary === 'string' &&
    briefing.risk_level in RISK_STYLES &&
    Array.isArray(briefing.immediate_actions)
  )
}

function useThreatBriefing(log, payload) {
  const [state, setState] = useState({ status: 'idle' })
  const controllerRef = useRef(null)

  useEffect(() => () => controllerRef.current?.abort(), [])

  const requestBriefing = useCallback(async () => {
    controllerRef.current?.abort()
    const controller = new AbortController()
    controllerRef.current = controller
    setState({ status: 'loading', startedAt: Date.now() })

    try {
      let result = await postThreatAnalysis({ log, payload }, controller.signal)
      if (result?.status === PENDING_STATUS && result.payload_hash) {
        result = await waitForBriefing(result.payload_hash, controller.signal)
      }
      if (!isValidBriefing(result?.briefing)) throw new Error(INVALID_RESPONSE_MESSAGE)
      setState({ status: 'success', briefing: result.briefing, model: result.model, cached: Boolean(result.cached) })
    } catch (error) {
      if (error.name !== 'AbortError') setState({ status: 'error', message: error.message })
    }
  }, [log, payload])

  return { state, requestBriefing }
}

function useElapsedSeconds(startedAt) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!startedAt) return
    const timer = setInterval(() => setNow(Date.now()), 250)
    return () => clearInterval(timer)
  }, [startedAt])
  return startedAt ? Math.max(0, Math.floor((now - startedAt) / 1000)) : 0
}

function Spinner() {
  return (
    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true" className="h-4 w-4 animate-spin">
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
      <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeLinecap="round" strokeWidth="3" />
    </svg>
  )
}

function AnalyzeButton({ isLoading, elapsedSeconds, onClick }) {
  const label = isLoading ? `Gemini 분석 중... ${elapsedSeconds}s` : '✨ AI 위협 분석 요약'
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={isLoading}
      aria-busy={isLoading}
      className="group relative inline-flex items-center justify-center gap-2 overflow-hidden rounded-lg bg-gradient-to-r from-violet-600 via-fuchsia-600 to-cyan-500 px-4 py-2 text-sm font-semibold text-white shadow-lg shadow-fuchsia-900/40 transition-all duration-300 hover:shadow-fuchsia-500/40 hover:brightness-110 active:brightness-95 disabled:cursor-wait disabled:opacity-80"
    >
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 -translate-x-full bg-gradient-to-r from-transparent via-white/25 to-transparent transition-transform duration-700 group-hover:translate-x-full"
      />
      {isLoading && <Spinner />}
      <span className="relative">{label}</span>
    </button>
  )
}

function BriefingSkeleton() {
  return (
    <div aria-hidden="true" className="space-y-3 rounded-lg border border-violet-500/30 bg-violet-950/20 p-4">
      {['w-1/3', 'w-full', 'w-5/6', 'w-1/4', 'w-full', 'w-2/3'].map((width, index) => (
        <div key={index} className={`h-3 animate-pulse rounded bg-violet-400/15 ${width}`} />
      ))}
    </div>
  )
}

function BriefingField({ title, children }) {
  return (
    <div className="space-y-1.5">
      <h4 className="text-[11px] font-semibold uppercase tracking-wider text-violet-300/80">{title}</h4>
      {children}
    </div>
  )
}

function BriefingCard({ briefing, model, cached }) {
  const risk = RISK_STYLES[briefing.risk_level]
  return (
    <article className="animate-fade-in space-y-4 rounded-lg border border-violet-500/40 bg-gradient-to-br from-violet-950/50 via-slate-950 to-slate-950 p-4 shadow-lg shadow-violet-950/40">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-sm font-semibold text-violet-200">✨ AI 위협 분석 요약</span>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className={`rounded-md px-2 py-0.5 text-xs font-bold ring-1 ring-inset ${risk.tone}`}>
            위험도 {risk.label} · {briefing.risk_level}
          </span>
          <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-400">{model}</span>
          {cached && <span className="rounded-md bg-slate-800 px-2 py-0.5 text-[11px] text-slate-500">캐시됨</span>}
        </div>
      </header>

      <BriefingField title="공격 의도 (Intent)">
        <p className="break-words text-sm leading-relaxed text-slate-200">{briefing.intent}</p>
      </BriefingField>
      <BriefingField title="위험성 (Risk)">
        <p className="break-words text-sm leading-relaxed text-slate-200">{briefing.risk_summary}</p>
      </BriefingField>
      <BriefingField title="즉각 조치 방안 (Actions)">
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
      </BriefingField>

      <p className="border-t border-slate-800 pt-3 text-[11px] text-slate-500">
        AI가 생성한 참고용 분석입니다. 최종 대응 판단은 관제 분석가가 수행하세요.
      </p>
    </article>
  )
}

function BriefingError({ message, onRetry }) {
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/40 bg-rose-950/30 px-4 py-3">
      <p className="min-w-0 break-words text-sm text-rose-300">AI 분석 실패: {message}</p>
      <button
        type="button"
        onClick={onRetry}
        className="shrink-0 rounded-md border border-rose-400/50 px-3 py-1 text-xs font-semibold text-rose-200 transition-colors duration-200 hover:bg-rose-500/15"
      >
        다시 시도
      </button>
    </div>
  )
}

function AiThreatBriefing({ log, payload }) {
  const { state, requestBriefing } = useThreatBriefing(log, payload)
  const elapsedSeconds = useElapsedSeconds(state.status === 'loading' ? state.startedAt : null)
  const resultRef = useRef(null)

  useEffect(() => {
    if (state.status === 'success' || state.status === 'error') {
      resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    }
  }, [state.status])

  return (
    <section aria-labelledby="ai-briefing-title" className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h3 id="ai-briefing-title" className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            AI Threat Briefing (AI 위협 분석)
          </h3>
          <p className="mt-0.5 text-[11px] text-slate-500">로그 원문과 페이로드를 Gemini에 전달해 의도·위험성·조치 방안을 요약합니다.</p>
        </div>
        <AnalyzeButton
          isLoading={state.status === 'loading'}
          elapsedSeconds={elapsedSeconds}
          onClick={requestBriefing}
        />
      </div>

      <div ref={resultRef} aria-live="polite">
        {state.status === 'loading' && <BriefingSkeleton />}
        {state.status === 'error' && <BriefingError message={state.message} onRetry={requestBriefing} />}
        {state.status === 'success' && <BriefingCard briefing={state.briefing} model={state.model} cached={state.cached} />}
      </div>
    </section>
  )
}

export default AiThreatBriefing
