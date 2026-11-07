import { useState } from 'react'
import { GEMINI_AI_STUDIO_URL, GEMINI_API_KEY_MAX_LENGTH, isValidGeminiApiKey } from '../utils/geminiApiKey.js'

function LinkButton({ onClick, children, disabled }) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className="shrink-0 rounded-md px-3 py-1.5 text-xs font-semibold text-slate-300 ring-1 ring-inset ring-slate-600 transition-colors duration-200 hover:text-slate-100 hover:ring-slate-400 disabled:cursor-not-allowed disabled:opacity-50"
    >
      {children}
    </button>
  )
}

function Notice({ tone, children, action }) {
  const tones = {
    danger: 'border-rose-500/40 bg-rose-950/30 text-rose-400',
    warning: 'border-amber-500/40 bg-amber-950/20 text-amber-300',
    success: 'border-emerald-500/30 bg-emerald-950/20 text-emerald-300',
    info: 'border-cyan-500/30 bg-cyan-950/20 text-cyan-200',
    muted: 'border-slate-700 bg-slate-900/40 text-slate-400',
  }
  return (
    <div
      role={tone === 'danger' ? 'alert' : undefined}
      className={`flex flex-wrap items-center justify-between gap-3 rounded-md border px-3 py-2.5 ${tones[tone]}`}
    >
      <p className="min-w-0 break-words text-xs leading-relaxed">{children}</p>
      {action}
    </div>
  )
}

function KeyStatus({ keyStatus, hasTypedKey, isTypedKeyValid, isMarkedForRemoval, onRemove, onUndoRemove, disabled }) {
  if (hasTypedKey && !isTypedKeyValid) {
    return <Notice tone="danger">API 키 형식이 올바르지 않습니다. 공백 없이 16자 이상의 영문·숫자·기호로 입력하세요.</Notice>
  }
  if (hasTypedKey) {
    return <Notice tone="info">저장하면 입력한 키가 backend/.env의 키보다 우선 적용됩니다.</Notice>
  }
  if (isMarkedForRemoval) {
    const fallback = keyStatus.envFallback
      ? 'backend/.env의 GEMINI_API_KEY를 대신 사용합니다.'
      : '사용할 수 있는 키가 없어 클라우드 분석이 동작하지 않습니다.'
    return (
      <Notice tone="warning" action={<LinkButton onClick={onUndoRemove}>삭제 취소</LinkButton>}>
        저장하면 Settings에 저장된 키를 삭제합니다. {fallback}
      </Notice>
    )
  }
  if (keyStatus.source === 'runtime') {
    return (
      <Notice
        tone="success"
        action={
          <LinkButton onClick={onRemove} disabled={disabled}>
            저장된 키 삭제
          </LinkButton>
        }
      >
        ✓ Settings에 저장된 키를 사용 중입니다 <span className="ml-1 font-mono">{keyStatus.hint}</span>
      </Notice>
    )
  }
  if (keyStatus.source === 'env') {
    return (
      <Notice tone="muted">
        backend/.env의 GEMINI_API_KEY를 사용 중입니다. 위에 키를 입력해 저장하면 입력한 키가 우선 적용됩니다.
      </Notice>
    )
  }
  return (
    <Notice tone="danger">
      Gemini API 키가 없어 클라우드 분석을 사용할 수 없습니다. 위에 키를 입력해 저장하세요.{' '}
      <a
        href={GEMINI_AI_STUDIO_URL}
        target="_blank"
        rel="noreferrer noopener"
        className="font-semibold underline underline-offset-2 hover:text-rose-300"
      >
        Google AI Studio에서 발급
      </a>
    </Notice>
  )
}

/** Write-only secret input: the stored key is never sent back to the browser, only its source and last characters. */
function GeminiApiKeyPanel({ value, isMarkedForRemoval, keyStatus, onChange, disabled }) {
  const [isRevealed, setIsRevealed] = useState(false)
  const hasTypedKey = value.trim() !== ''
  const isTypedKeyValid = isValidGeminiApiKey(value)
  const hasStoredKey = keyStatus.source === 'runtime'
  const placeholder = hasStoredKey ? '새 키를 입력하면 저장된 키를 교체합니다' : 'Google AI Studio에서 발급한 API 키'

  return (
    <div className="space-y-3">
      <div className="flex gap-2">
        <input
          type={isRevealed ? 'text' : 'password'}
          value={value}
          onChange={(event) => onChange({ geminiApiKey: event.target.value, clearGeminiApiKey: false })}
          disabled={disabled}
          maxLength={GEMINI_API_KEY_MAX_LENGTH}
          spellCheck={false}
          autoComplete="new-password"
          data-1p-ignore
          data-lpignore="true"
          aria-label="Gemini API Key"
          aria-invalid={hasTypedKey && !isTypedKeyValid}
          placeholder={placeholder}
          className="min-w-0 flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-200 placeholder:font-sans placeholder:text-slate-600 focus:border-cyan-500/70 focus:outline-none focus:ring-2 focus:ring-cyan-400/40 disabled:cursor-not-allowed disabled:opacity-50"
        />
        <LinkButton onClick={() => setIsRevealed((revealed) => !revealed)} disabled={disabled}>
          {isRevealed ? '숨기기' : '표시'}
        </LinkButton>
      </div>
      <KeyStatus
        keyStatus={keyStatus}
        hasTypedKey={hasTypedKey}
        isTypedKeyValid={isTypedKeyValid}
        isMarkedForRemoval={isMarkedForRemoval}
        onRemove={() => onChange({ geminiApiKey: '', clearGeminiApiKey: true })}
        onUndoRemove={() => onChange({ clearGeminiApiKey: false })}
        disabled={disabled}
      />
      <p className="text-[11px] leading-relaxed text-slate-500">
        키는 서버의 backend/runtime_config.json에만 저장되며(현재 사용자만 접근 가능), 저장 후에는 화면에 다시 표시되지 않습니다.
      </p>
    </div>
  )
}

export default GeminiApiKeyPanel
