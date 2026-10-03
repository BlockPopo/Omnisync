import { memo } from 'react'
import { formatReplayTime } from '../utils/replayTime.js'

const SLIDER_STEP_MS = 1000

function PlayIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" className="h-5 w-5">
      <path d="M8 5.14v13.72a1 1 0 0 0 1.52.85l10.29-6.86a1 1 0 0 0 0-1.7L9.52 4.29A1 1 0 0 0 8 5.14z" />
    </svg>
  )
}

function PauseIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" className="h-5 w-5">
      <rect x="6" y="5" width="4" height="14" rx="1" />
      <rect x="14" y="5" width="4" height="14" rx="1" />
    </svg>
  )
}

function ReplayTimeDisplay({ currentTime, isLive, onGoLive }) {
  if (isLive) {
    return (
      <div className="ml-auto flex shrink-0 items-center gap-2 rounded-md border border-rose-500/40 sm:ml-0 bg-slate-900 px-3 py-2">
        <span className="h-2 w-2 animate-pulse rounded-full bg-rose-500" />
        <div className="text-right">
          <p className="text-[10px] font-semibold uppercase tracking-wider text-rose-400">Live</p>
          <p className="font-mono text-sm font-semibold text-cyan-300">{formatReplayTime(currentTime)}</p>
        </div>
      </div>
    )
  }

  return (
    <div className="ml-auto flex shrink-0 items-center gap-2 sm:ml-0">
      <div className="rounded-md border border-cyan-500/30 bg-slate-900 px-3 py-2 text-right">
        <p className="text-[10px] uppercase tracking-wider text-slate-500">Replay Time</p>
        <p className="font-mono text-sm font-semibold text-cyan-300">{formatReplayTime(currentTime)}</p>
      </div>
      <button
        type="button"
        onClick={onGoLive}
        aria-label="실시간 모드로 복귀"
        className="rounded-md border border-slate-600 px-2.5 py-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400 transition-colors duration-200 hover:border-rose-500/50 hover:bg-rose-500/5 hover:text-rose-400"
      >
        Live
      </button>
    </div>
  )
}

function TimelineReplay({
  timeRange,
  currentTime,
  isPlaying,
  isLive,
  onTogglePlay,
  onSeek,
  onGoLive,
  replayedCount,
  totalCount,
}) {
  return (
    <section className="flex min-w-0 flex-wrap items-center gap-4 rounded-lg border border-slate-700 bg-slate-800/80 px-4 py-4 sm:flex-nowrap sm:gap-5 sm:px-5">
      <button
        type="button"
        onClick={onTogglePlay}
        aria-label={isPlaying ? '일시정지' : '재생'}
        className="flex h-11 w-11 shrink-0 items-center justify-center rounded-full border border-cyan-500/50 text-cyan-400 transition-colors duration-200 hover:border-cyan-400 hover:bg-cyan-500/10 active:bg-cyan-500/20"
      >
        {isPlaying ? <PauseIcon /> : <PlayIcon />}
      </button>

      <div className="order-last flex w-full min-w-0 flex-col gap-1.5 sm:order-none sm:w-auto sm:flex-1">
        <div className="flex items-center justify-between gap-2 text-xs">
          <span className="truncate font-semibold uppercase tracking-wider text-slate-400">Attack Replay</span>
          <span className="shrink-0 whitespace-nowrap text-slate-500">
            {replayedCount} / {totalCount} events
          </span>
        </div>
        <input
          type="range"
          min={timeRange.start}
          max={timeRange.end}
          step={SLIDER_STEP_MS}
          value={currentTime}
          onChange={(event) => onSeek(Number(event.target.value))}
          aria-label="리플레이 시점"
          aria-valuetext={isLive ? `실시간, ${formatReplayTime(currentTime)}` : formatReplayTime(currentTime)}
          className="w-full cursor-pointer accent-cyan-400"
        />
        <div className="flex justify-between gap-2 font-mono text-[11px] text-slate-500">
          <span>{formatReplayTime(timeRange.start)}</span>
          <span>{formatReplayTime(timeRange.end)}</span>
        </div>
      </div>

      <ReplayTimeDisplay currentTime={currentTime} isLive={isLive} onGoLive={onGoLive} />
    </section>
  )
}

export default memo(TimelineReplay)
