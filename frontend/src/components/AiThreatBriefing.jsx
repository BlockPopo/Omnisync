import { useCallback, useEffect, useRef, useState } from 'react'
import { fetchThreatAnalysis, postThreatAnalysis } from '../api/omnisyncApi.js'
import { isValidBriefing } from '../utils/briefing.js'
import BriefingReport from './ThreatBriefingReport.jsx'

const INVALID_RESPONSE_MESSAGE = 'AI 분석 결과 형식이 올바르지 않습니다.'
const STILL_PENDING_MESSAGE = 'AI 분석이 지연되고 있습니다. 잠시 후 다시 시도하세요.'
const PENDING_STATUS = 'pending'
const UNAVAILABLE_STATUS = 'analysis_unavailable'
const POLL_INTERVAL_MS = 1500
const POLL_TIMEOUT_MS = 120_000
const POLL_DEADLINE_GRACE_MS = 15_000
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

/** A slow engine (hybrid: two serial LLM calls) announces its own upper bound as `max_wait_seconds`; wait a bit past it
 * so the server's own timeout error arrives before the client gives up. Never below the default. */
function pollTimeoutMs(maxWaitSeconds) {
  return Number.isFinite(maxWaitSeconds) ? Math.max(POLL_TIMEOUT_MS, maxWaitSeconds * 1000 + POLL_DEADLINE_GRACE_MS) : POLL_TIMEOUT_MS
}

/** Slow Path: the server answered "in progress"; poll until the background AI analysis finishes. */
async function waitForBriefing(payloadHash, signal, maxWaitSeconds) {
  const deadline = Date.now() + pollTimeoutMs(maxWaitSeconds)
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
        result = await waitForBriefing(result.payload_hash, controller.signal, result.max_wait_seconds)
      }
      if (controller.signal.aborted) return
      if (result?.status === UNAVAILABLE_STATUS) throw new Error(result.message || INVALID_RESPONSE_MESSAGE)
      if (!isValidBriefing(result?.briefing)) throw new Error(INVALID_RESPONSE_MESSAGE)
      setState({
        status: 'success',
        briefing: result.briefing,
        context: result.context ?? null,
        model: result.model,
        provider: result.provider ?? null,
        maskedItemCount: result.masked_item_count ?? 0,
        cached: Boolean(result.cached),
      })
    } catch (error) {
      if (controller.signal.aborted || error.name === 'AbortError') return
      setState({ status: 'error', message: error.message })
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
  const label = isLoading ? `AI 분석 중... ${elapsedSeconds}s` : '✨ AI 위협 분석 요약'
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

function AiThreatBriefing({ log, payload, isIpBlocked }) {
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
          <p className="mt-0.5 text-[11px] text-slate-500">같은 IP의 전 벤더 로그 이력을 AI에 함께 전달해 킬체인 연관 분석과 근본 조치 가이드를 제공합니다. 엔진은 Settings에서 선택합니다.</p>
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
        {state.status === 'success' && <BriefingReport
            log={log}
            isIpBlocked={isIpBlocked}
            briefing={state.briefing}
            context={state.context}
            model={state.model}
            provider={state.provider}
            maskedItemCount={state.maskedItemCount}
            cached={state.cached}
          />}
      </div>
    </section>
  )
}

export default AiThreatBriefing
