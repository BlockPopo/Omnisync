import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { fetchLogs, postBlockIp } from '../api/omnisyncApi.js'
import { reconcileLogs } from '../utils/logReconciliation.js'
import {
  collectMaliciousSourceIps,
  detectBurstSources,
  mergeCriticalAlerts,
  resolveBurstThreshold,
  withAlertActivity,
} from '../utils/threatDetection.js'

export const POLL_INTERVAL_MS = 2000
const MAX_VISIBLE_TOASTS = 4

/**
 * Owns everything that must survive page navigation: log polling, burst detection,
 * SOAR block actions and toasts. Mounted once by the layout and shared via <Outlet context>.
 */
export function useSocMonitor() {
  const [logs, setLogs] = useState([])
  const [metrics, setMetrics] = useState(null)
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState(null)
  const [lastSyncedAt, setLastSyncedAt] = useState(null)
  const [criticalAlerts, setCriticalAlerts] = useState([])
  const [toasts, setToasts] = useState([])
  const [responseRevision, setResponseRevision] = useState(0)
  const alertedIpsRef = useRef(new Set())
  const resolvedIpsRef = useRef(new Set())

  const burstThreshold = resolveBurstThreshold(metrics?.alert_threshold)
  const alerts = useMemo(
    () => withAlertActivity(criticalAlerts, collectMaliciousSourceIps(logs)),
    [criticalAlerts, logs],
  )

  const dismissToast = useCallback((toastId) => {
    setToasts((currentToasts) => currentToasts.filter((toast) => toast.id !== toastId))
  }, [])

  const pushToasts = useCallback((newToasts) => {
    setToasts((currentToasts) => [...currentToasts, ...newToasts].slice(-MAX_VISIBLE_TOASTS))
  }, [])

  const registerCriticalAlerts = useCallback(
    (latestLogs, threshold) => {
      const bursts = detectBurstSources(latestLogs, threshold).filter((burst) => !resolvedIpsRef.current.has(burst.ip))
      if (bursts.length === 0) return

      const detectedAt = Date.now()
      const newlyDetected = bursts.filter((burst) => !alertedIpsRef.current.has(burst.ip))
      newlyDetected.forEach((burst) => alertedIpsRef.current.add(burst.ip))

      setCriticalAlerts((existingAlerts) => mergeCriticalAlerts(existingAlerts, bursts))
      if (newlyDetected.length > 0) {
        pushToasts(
          newlyDetected.map((burst) => ({
            id: `burst-${burst.ip}-${detectedAt}`,
            variant: 'burst',
            ip: burst.ip,
            count: burst.count,
          })),
        )
      }
    },
    [pushToasts],
  )

  const blockMaliciousIp = useCallback(
    async (alert) => {
      const { ip } = alert
      resolvedIpsRef.current.add(ip)
      setCriticalAlerts((existingAlerts) => existingAlerts.filter((existing) => existing.ip !== ip))

      try {
        await postBlockIp({ ip, peakCount: alert.peakCount, vendors: alert.vendors })
        setResponseRevision((revision) => revision + 1)
        pushToasts([{ id: `block-${ip}-${Date.now()}`, variant: 'blockApplied', ip }])
      } catch (blockError) {
        resolvedIpsRef.current.delete(ip)
        pushToasts([{ id: `block-failed-${ip}-${Date.now()}`, variant: 'blockFailed', ip, reason: blockError.message }])
      }
    },
    [pushToasts],
  )

  useEffect(() => {
    let inFlightController = null

    const pollLogs = async () => {
      if (inFlightController || document.visibilityState === 'hidden') return
      const controller = new AbortController()
      inFlightController = controller
      try {
        const payload = await fetchLogs(controller.signal)
        const latestLogs = Array.isArray(payload?.logs) ? payload.logs : []
        const latestMetrics = payload?.metrics ?? null
        setLogs((previousLogs) => reconcileLogs(previousLogs, latestLogs))
        setMetrics(latestMetrics)
        setError(null)
        setLastSyncedAt(Date.now())
        registerCriticalAlerts(latestLogs, resolveBurstThreshold(latestMetrics?.alert_threshold))
      } catch (fetchError) {
        if (fetchError.name === 'AbortError') return
        setError(fetchError.message)
      } finally {
        if (inFlightController === controller) inFlightController = null
        if (!controller.signal.aborted) setIsLoading(false)
      }
    }

    const pollWhenVisible = () => document.visibilityState === 'visible' && pollLogs()

    pollLogs()
    const timer = setInterval(pollLogs, POLL_INTERVAL_MS)
    document.addEventListener('visibilitychange', pollWhenVisible)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange', pollWhenVisible)
      inFlightController?.abort()
    }
  }, [registerCriticalAlerts])

  return {
    logs,
    metrics,
    isLoading,
    error,
    lastSyncedAt,
    alerts,
    burstThreshold,
    blockMaliciousIp,
    responseRevision,
    toasts,
    dismissToast,
  }
}

export function useSocData() {
  return useOutletContext()
}
