function StatusMessage({ children, tone = 'text-slate-400' }) {
  return (
    <div role="status" className="flex flex-1 items-center justify-center py-24">
      <p className={`text-lg ${tone}`}>{children}</p>
    </div>
  )
}

/** Shows sync/empty/error states until the first batch of logs is available. */
function LiveDataGate({ isLoading, error, hasData, children }) {
  if (isLoading) return <StatusMessage>위협 데이터를 동기화 중입니다...</StatusMessage>
  if (error && !hasData) {
    return <StatusMessage tone="text-rose-400">로그 데이터를 불러오지 못했습니다: {error}</StatusMessage>
  }
  if (!hasData) return <StatusMessage>수집된 이벤트가 없습니다.</StatusMessage>
  return children
}

export default LiveDataGate
