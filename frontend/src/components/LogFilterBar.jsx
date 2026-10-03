import { memo } from 'react'
import { ALL_VENDORS, isFilterActive } from '../utils/logFilters.js'

const FIELD_STYLE =
  'rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 transition-colors duration-200 hover:border-slate-600 focus:border-cyan-500 focus:outline-none'

function LogFilterBar({ vendors, vendor, ipQuery, onVendorChange, onIpQueryChange, onReset, matchedCount, totalCount }) {
  const isFiltered = isFilterActive(vendor, ipQuery)

  return (
    <div
      role="search"
      aria-label="로그 필터"
      className="flex min-w-0 flex-wrap items-end gap-3 rounded-lg border border-slate-700 bg-slate-800/50 px-4 py-4 sm:px-5"
    >
      <label className="flex w-full flex-col gap-1.5 text-xs font-medium text-slate-400 sm:w-auto">
        벤더 (Vendor)
        <select
          value={vendor}
          onChange={(event) => onVendorChange(event.target.value)}
          className={`${FIELD_STYLE} w-full sm:w-auto sm:min-w-44`}
        >
          <option value={ALL_VENDORS}>전체 벤더</option>
          {vendors.map((vendorName) => (
            <option key={vendorName} value={vendorName}>
              {vendorName}
            </option>
          ))}
        </select>
      </label>

      <label className="flex w-full min-w-0 flex-1 flex-col gap-1.5 text-xs font-medium text-slate-400 sm:w-auto sm:min-w-64">
        Source IP 검색
        <input
          type="search"
          inputMode="decimal"
          value={ipQuery}
          onChange={(event) => onIpQueryChange(event.target.value)}
          placeholder="예: 185.220 또는 192.168.1.100"
          spellCheck={false}
          autoComplete="off"
          className={`${FIELD_STYLE} w-full min-w-0 font-mono`}
        />
      </label>

      <button
        type="button"
        onClick={onReset}
        disabled={!isFiltered}
        className="whitespace-nowrap rounded-md border border-slate-600 px-3 py-2 text-xs font-semibold text-slate-300 transition-colors duration-200 hover:border-cyan-400 hover:text-cyan-200 disabled:cursor-not-allowed disabled:opacity-40"
      >
        필터 초기화
      </button>

      <p role="status" className="ml-auto self-center whitespace-nowrap font-mono text-xs text-slate-500">
        <span className="text-cyan-300">{matchedCount}</span> / {totalCount} events
      </p>
    </div>
  )
}

export default memo(LogFilterBar)
