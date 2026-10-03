import { Component } from 'react'

const CHUNK_LOAD_ERROR_PATTERN = /dynamically imported module|Importing a module script failed|ChunkLoadError/i

function isChunkLoadError(error) {
  return CHUNK_LOAD_ERROR_PATTERN.test(`${error?.name ?? ''} ${error?.message ?? ''}`)
}

class ChartErrorBoundary extends Component {
  state = { error: null }

  static getDerivedStateFromError(error) {
    return { error }
  }

  componentDidCatch(error) {
    console.error('TrafficChart failed to render', error)
  }

  retry = () => {
    // React.lazy caches a rejected import, so a failed chunk can only be refetched by reloading.
    if (isChunkLoadError(this.state.error)) {
      window.location.reload()
      return
    }
    this.setState({ error: null })
  }

  render() {
    if (!this.state.error) return this.props.children

    return (
      <section
        role="alert"
        className="flex h-72 w-full items-center justify-center gap-3 rounded-lg border border-slate-700 text-sm text-slate-500"
      >
        트래픽 차트를 표시할 수 없습니다.
        <button
          type="button"
          onClick={this.retry}
          className="rounded-md border border-slate-600 px-2.5 py-1 text-xs text-slate-300 transition-colors duration-200 hover:border-cyan-400 hover:text-cyan-200"
        >
          다시 시도
        </button>
      </section>
    )
  }
}

export default ChartErrorBoundary
