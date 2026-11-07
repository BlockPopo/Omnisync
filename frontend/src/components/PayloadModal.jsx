import { useEffect, useMemo, useRef, useState } from 'react'
import { extractSuspiciousPayload } from '../utils/payload.js'
import AiThreatBriefing from './AiThreatBriefing.jsx'

const HASH_UNAVAILABLE = 'unavailable'
const HASH_PREVIEW_HEAD = 10
const HASH_PREVIEW_TAIL = 13
const COPY_FEEDBACK_MS = 1500
const COPY_STATUS_LABELS = { idle: '복사', copied: '복사됨', failed: '복사 실패' }
const FOCUSABLE_SELECTOR = 'button:not([disabled]), [href], input:not([disabled]), [tabindex]:not([tabindex="-1"])'

function trapTabKey(event, container) {
  const focusable = [...(container?.querySelectorAll(FOCUSABLE_SELECTOR) ?? [])]
  if (focusable.length === 0) {
    event.preventDefault()
    return
  }
  const first = focusable[0]
  const last = focusable.at(-1)
  const isFocusInside = container.contains(document.activeElement)

  if (event.shiftKey && (document.activeElement === first || !isFocusInside)) {
    event.preventDefault()
    last.focus()
  } else if (!event.shiftKey && (document.activeElement === last || !isFocusInside)) {
    event.preventDefault()
    first.focus()
  }
}

async function computeSha256(text) {
  if (!globalThis.crypto?.subtle) return null
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function copyWithSelectionFallback(text) {
  const textarea = document.createElement('textarea')
  textarea.value = text
  textarea.setAttribute('readonly', '')
  textarea.className = 'fixed -left-[9999px] opacity-0'
  document.body.appendChild(textarea)
  try {
    textarea.select()
    return document.execCommand('copy')
  } catch {
    return false
  } finally {
    textarea.remove()
  }
}

async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return copyWithSelectionFallback(text)
  }
}

function formatHashPreview(hash) {
  return `${hash.slice(0, HASH_PREVIEW_HEAD)}...${hash.slice(-HASH_PREVIEW_TAIL)}`
}

function CloseIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true" className="h-5 w-5">
      <path strokeLinecap="round" d="M6 6l12 12M18 6L6 18" />
    </svg>
  )
}

function HashIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true" className="h-4 w-4 shrink-0 text-amber-400">
      <path strokeLinecap="round" d="M9 3L7 21M17 3l-2 18M4 8h17M3 16h17" />
    </svg>
  )
}

function WarningIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true" className="h-5 w-5 text-rose-400">
      <path strokeLinejoin="round" d="M12 3L2 21h20L12 3z" />
      <path strokeLinecap="round" d="M12 10v5M12 18h.01" />
    </svg>
  )
}

function HashBadge({ hash }) {
  const [copyStatus, setCopyStatus] = useState('idle')

  useEffect(() => {
    if (copyStatus === 'idle') return
    const timer = setTimeout(() => setCopyStatus('idle'), COPY_FEEDBACK_MS)
    return () => clearTimeout(timer)
  }, [copyStatus])

  const isHashReady = Boolean(hash) && hash !== HASH_UNAVAILABLE
  const hashLabel = isHashReady ? formatHashPreview(hash) : hash ? '계산 불가' : '계산 중...'

  const copyHash = async () => {
    setCopyStatus((await copyToClipboard(hash)) ? 'copied' : 'failed')
  }

  return (
    <button
      type="button"
      onClick={copyHash}
      disabled={!isHashReady}
      title={isHashReady ? hash : undefined}
      className="inline-flex max-w-full items-center gap-2 rounded-md bg-amber-500/10 px-3 py-1.5 font-mono text-xs text-amber-200 ring-1 ring-inset ring-amber-500/30 transition-colors duration-200 hover:bg-amber-500/20 hover:ring-amber-400/50 disabled:cursor-not-allowed disabled:opacity-60"
    >
      <HashIcon />
      <span className="truncate">Hash: {hashLabel}</span>
      <span className="shrink-0 font-sans text-amber-400">{COPY_STATUS_LABELS[copyStatus]}</span>
    </button>
  )
}

function SectionHeading({ id, title, caption }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-1">
      <h3 id={id} className="text-xs font-semibold uppercase tracking-wider text-slate-300">
        {title}
      </h3>
      {caption && <span className="min-w-0 break-all text-[11px] text-slate-500">{caption}</span>}
    </div>
  )
}

function PayloadModal({ log, isIpBlocked, onClose }) {
  const payload = useMemo(() => extractSuspiciousPayload(log), [log])
  const rawLogJson = useMemo(() => JSON.stringify(log, null, 2), [log])
  const [hash, setHash] = useState(null)
  const dialogRef = useRef(null)
  const closeButtonRef = useRef(null)

  useEffect(() => {
    const previouslyFocused = document.activeElement
    closeButtonRef.current?.focus()
    return () => {
      if (previouslyFocused?.isConnected) previouslyFocused.focus()
    }
  }, [])

  useEffect(() => {
    let isCancelled = false
    computeSha256(payload.value)
      .then((digest) => !isCancelled && setHash(digest ?? HASH_UNAVAILABLE))
      .catch(() => !isCancelled && setHash(HASH_UNAVAILABLE))
    return () => {
      isCancelled = true
    }
  }, [payload.value])

  useEffect(() => {
    const handleKeyDown = (event) => {
      if (event.key === 'Escape') onClose()
      else if (event.key === 'Tab') trapTabKey(event, dialogRef.current)
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [onClose])

  const closeOnOverlayClick = (event) => {
    if (event.target === event.currentTarget) onClose()
  }

  return (
    <div
      onClick={closeOnOverlayClick}
      className="fixed inset-0 z-50 flex animate-fade-in items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="payload-modal-title"
        className="flex max-h-[90vh] w-full max-w-4xl animate-modal-in flex-col rounded-xl border border-rose-500/50 bg-slate-900 shadow-2xl shadow-rose-950/40"
      >
        <header className="flex shrink-0 items-center justify-between border-b border-slate-700 px-6 py-4">
          <div className="flex items-center gap-2">
            <WarningIcon />
            <h2 id="payload-modal-title" className="text-lg font-bold text-rose-400">
              위협 분석 (Threat Analysis)
            </h2>
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            onClick={onClose}
            aria-label="닫기"
            className="rounded-md p-1 text-slate-400 transition-colors duration-200 hover:bg-slate-800 hover:text-slate-200"
          >
            <CloseIcon />
          </button>
        </header>

        <div className="space-y-6 overflow-y-auto px-6 py-5">
          <section aria-labelledby="suspicious-payload-title" className="space-y-3">
            <SectionHeading
              id="suspicious-payload-title"
              title="Suspicious Payload (의심 페이로드)"
              caption={
                <>
                  <span className="font-mono text-cyan-300">{payload.eventId}</span> · {payload.vendor} ·{' '}
                  <span className="font-mono">{payload.field}</span>
                </>
              }
            />
            <pre
              tabIndex={0}
              aria-labelledby="suspicious-payload-title"
              className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-rose-500/40 bg-rose-950/40 p-4 font-mono text-sm text-rose-200"
            >
              {payload.value}
            </pre>
            <HashBadge hash={hash} />
          </section>

          <AiThreatBriefing log={log} payload={payload.value} isIpBlocked={isIpBlocked} />

          <section aria-labelledby="raw-log-title" className="space-y-3">
            <SectionHeading id="raw-log-title" title="Raw Log Data (전체 원본 로그)" caption="Normalized CEF · JSON" />
            <pre
              tabIndex={0}
              aria-labelledby="raw-log-title"
              className="max-h-64 overflow-auto rounded-lg border border-slate-700 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-emerald-400 shadow-inner shadow-black/60"
            >
              <code>{rawLogJson}</code>
            </pre>
          </section>
        </div>
      </div>
    </div>
  )
}

export default PayloadModal
