import { memo, useCallback, useEffect, useRef, useState } from 'react'

// Must match the `toast-timer` animation duration in tailwind.config.js.
const TOAST_DURATION_MS = 3000

/** Calls `onExpire` after `durationMs` of un-paused time; pausing keeps the remaining budget. */
function usePausableTimeout(onExpire, durationMs, isPaused) {
  const remainingMsRef = useRef(durationMs)

  useEffect(() => {
    if (isPaused) return
    const startedAt = Date.now()
    const timer = setTimeout(onExpire, Math.max(remainingMsRef.current, 0))
    return () => {
      clearTimeout(timer)
      remainingMsRef.current -= Date.now() - startedAt
    }
  }, [onExpire, isPaused])
}

function IpLabel({ ip, tone }) {
  return <span className={`font-mono font-semibold ${tone}`}>{ip}</span>
}

const TOAST_VARIANTS = {
  burst: {
    role: 'alert',
    border: 'border-l-rose-500',
    icon: 'text-rose-400',
    timer: 'bg-rose-500/60',
    iconPath: (
      <>
        <path strokeLinejoin="round" d="M12 3L2 21h20L12 3z" />
        <path strokeLinecap="round" d="M12 10v5M12 18h.01" />
      </>
    ),
    renderMessage: (toast) => (
      <>
        경고: <IpLabel ip={toast.ip} tone="text-rose-300" />에서 비정상적인 접근 시도 폭증
      </>
    ),
    renderDetail: (toast) => `차단 ${toast.count}건 탐지 · Critical Alerts에 등록됨`,
  },
  blockApplied: {
    role: 'status',
    border: 'border-l-emerald-500',
    icon: 'text-emerald-400',
    timer: 'bg-emerald-500/60',
    iconPath: <path strokeLinecap="round" strokeLinejoin="round" d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3zm-3 9l2 2 4-4" />,
    renderMessage: (toast) => (
      <>
        <IpLabel ip={toast.ip} tone="text-emerald-300" /> FortiGate 차단 정책이 자동 업데이트되었습니다.
      </>
    ),
    renderDetail: () => 'SOAR Playbook 실행 완료 · Resolved',
  },
  blockDuplicate: {
    role: 'status',
    border: 'border-l-sky-500',
    icon: 'text-sky-400',
    timer: 'bg-sky-500/60',
    iconPath: (
      <>
        <rect x="5" y="11" width="14" height="10" rx="2" />
        <path strokeLinecap="round" d="M8 11V7a4 4 0 0 1 8 0v4" />
      </>
    ),
    renderMessage: (toast) => (
      <>
        <IpLabel ip={toast.ip} tone="text-sky-300" />은(는) 이미 차단된 IP입니다.
      </>
    ),
    renderDetail: (toast) => toast.reason ?? '중복 차단 요청이 거부되었습니다',
  },
  blockFailed: {
    role: 'alert',
    border: 'border-l-amber-500',
    icon: 'text-amber-400',
    timer: 'bg-amber-500/60',
    iconPath: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path strokeLinecap="round" d="M12 7v6M12 16.5h.01" />
      </>
    ),
    renderMessage: (toast) => (
      <>
        <IpLabel ip={toast.ip} tone="text-amber-300" /> 차단 정책을 서버에 동기화하지 못했습니다.
      </>
    ),
    renderDetail: (toast) => toast.reason ?? '네트워크 상태를 확인하세요',
  },
  unblockApplied: {
    role: 'status',
    border: 'border-l-sky-500',
    icon: 'text-sky-400',
    timer: 'bg-sky-500/60',
    iconPath: (
      <>
        <rect x="5" y="11" width="14" height="10" rx="2" />
        <path strokeLinecap="round" d="M8 11V8a4 4 0 0 1 7.5-2" />
      </>
    ),
    renderMessage: (toast) => (
      <>
        <IpLabel ip={toast.ip} tone="text-sky-300" /> 차단이 해제되었습니다.
      </>
    ),
    renderDetail: () => 'SOAR 정책에서 제거됨 · 이력 상태 UNBLOCKED',
  },
  unblockFailed: {
    role: 'alert',
    border: 'border-l-amber-500',
    icon: 'text-amber-400',
    timer: 'bg-amber-500/60',
    iconPath: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path strokeLinecap="round" d="M12 7v6M12 16.5h.01" />
      </>
    ),
    renderMessage: (toast) => (
      <>
        <IpLabel ip={toast.ip} tone="text-amber-300" /> 차단을 해제하지 못했습니다.
      </>
    ),
    renderDetail: (toast) => toast.reason ?? '네트워크 상태를 확인하세요',
  },
  settingsSaved: {
    role: 'status',
    placement: 'top',
    border: 'border-l-cyan-500',
    icon: 'text-cyan-400',
    timer: 'bg-cyan-500/60',
    iconPath: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path strokeLinecap="round" strokeLinejoin="round" d="M8 12.5l2.5 2.5L16 9.5" />
      </>
    ),
    renderMessage: () => '설정이 저장되어 즉시 적용되었습니다.',
    renderDetail: (toast) => toast.summary,
  },
}

const TOAST_PLACEMENTS = {
  top: {
    label: '시스템 알림',
    container: 'top-16 inset-x-0 items-center px-4',
    toastWidth: 'w-[26rem]',
    enterAnimation: 'animate-toast-drop',
  },
  corner: {
    label: '알림',
    container: 'bottom-4 right-4 sm:bottom-6 sm:right-6',
    toastWidth: 'w-80',
    enterAnimation: 'animate-toast-in',
  },
}

function toastVariant(toast) {
  return TOAST_VARIANTS[toast.variant] ?? TOAST_VARIANTS.burst
}

function Toast({ toast, onDismiss, placement }) {
  const variant = toastVariant(toast)
  const [isHovered, setIsHovered] = useState(false)
  const [isFocusWithin, setIsFocusWithin] = useState(false)
  const isPaused = isHovered || isFocusWithin

  const dismiss = useCallback(() => onDismiss(toast.id), [onDismiss, toast.id])
  usePausableTimeout(dismiss, TOAST_DURATION_MS, isPaused)

  const handleBlur = (event) => {
    if (!event.currentTarget.contains(event.relatedTarget)) setIsFocusWithin(false)
  }

  return (
    <div
      role={variant.role}
      onMouseEnter={() => setIsHovered(true)}
      onMouseLeave={() => setIsHovered(false)}
      onFocus={() => setIsFocusWithin(true)}
      onBlur={handleBlur}
      className={`pointer-events-auto relative ${placement.toastWidth} max-w-[calc(100vw-2rem)] ${placement.enterAnimation} overflow-hidden rounded-md border border-l-[3px] border-slate-700 bg-slate-900/95 shadow-xl shadow-black/40 backdrop-blur transition-colors duration-200 hover:border-slate-600 ${variant.border}`}
    >
      <div className="flex items-start gap-3 px-4 py-3">
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          aria-hidden="true"
          className={`mt-0.5 h-4 w-4 shrink-0 ${variant.icon}`}
        >
          {variant.iconPath}
        </svg>
        <div className="min-w-0 flex-1">
          <p className="text-sm text-slate-200">{variant.renderMessage(toast)}</p>
          <p className="mt-0.5 text-xs text-slate-500">{variant.renderDetail(toast)}</p>
        </div>
        <button
          type="button"
          onClick={dismiss}
          aria-label="알림 닫기"
          className="rounded text-slate-500 transition-colors duration-200 hover:text-slate-300"
        >
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true" className="h-4 w-4">
            <path strokeLinecap="round" d="M6 6l12 12M18 6L6 18" />
          </svg>
        </button>
      </div>
      <span
        aria-hidden="true"
        className={`absolute inset-x-0 bottom-0 h-0.5 origin-left animate-toast-timer ${variant.timer} ${
          isPaused ? '[animation-play-state:paused]' : '[animation-play-state:running]'
        }`}
      />
    </div>
  )
}

function ToastStack({ toasts, onDismiss }) {
  return Object.entries(TOAST_PLACEMENTS).map(([placementKey, placement]) => (
    <section
      key={placementKey}
      aria-label={placement.label}
      className={`pointer-events-none fixed z-40 flex flex-col gap-2 ${placement.container}`}
    >
      {toasts
        .filter((toast) => (toastVariant(toast).placement ?? 'corner') === placementKey)
        .map((toast) => (
          <Toast key={toast.id} toast={toast} onDismiss={onDismiss} placement={placement} />
        ))}
    </section>
  ))
}

export default memo(ToastStack)
