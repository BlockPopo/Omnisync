import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { deleteBlockIp, fetchLogs, postBlockIp } from '../api/omnisyncApi.js'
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
const HTTP_CONFLICT = 409
const HTTP_NOT_FOUND = 404
const EMPTY_IP_SET = new Set()

function toIpSet(ips) {
  return Array.isArray(ips) ? new Set(ips.filter((ip) => typeof ip === 'string')) : EMPTY_IP_SET
}

function isSameIpSet(a, b) {
  return a.size === b.size && [...a].every((ip) => b.has(ip))
}

function withIp(ipSet, ip) {
  return ipSet.has(ip) ? ipSet : new Set([...ipSet, ip])
}

function withoutIp(ipSet, ip) {
  if (!ipSet.has(ip)) return ipSet
  const next = new Set(ipSet)
  next.delete(ip)
  return next
}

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
  const [serverBlockedIps, setServerBlockedIps] = useState(EMPTY_IP_SET)
  const [locallyBlockedIps, setLocallyBlockedIps] = useState(EMPTY_IP_SET)
  const [locallyUnblockedIps, setLocallyUnblockedIps] = useState(EMPTY_IP_SET)
  const alertedIpsRef = useRef(new Set())
  const pendingBlockIpsRef = useRef(new Set())
  const pendingUnblockIpsRef = useRef(new Set())

  const blockedIps = useMemo(() => {
    const combined = new Set([...serverBlockedIps, ...locallyBlockedIps])
    locallyUnblockedIps.forEach((ip) => combined.delete(ip))
    return combined
  }, [serverBlockedIps, locallyBlockedIps, locallyUnblockedIps])
  const blockedIpsRef = useRef(blockedIps)
  useEffect(() => {
    blockedIpsRef.current = blockedIps
  }, [blockedIps])

  const burstThreshold = resolveBurstThreshold(metrics?.alert_threshold)
  const alerts = useMemo(
    () => withAlertActivity(criticalAlerts, collectMaliciousSourceIps(logs), blockedIps),
    [criticalAlerts, logs, blockedIps],
  )

  const dismissToast = useCallback((toastId) => {
    setToasts((currentToasts) => currentToasts.filter((toast) => toast.id !== toastId))
  }, [])

  const pushToasts = useCallback((newToasts) => {
    setToasts((currentToasts) => [...currentToasts, ...newToasts].slice(-MAX_VISIBLE_TOASTS))
  }, [])

  const notify = useCallback((toast) => pushToasts([{ id: `${toast.variant}-${Date.now()}`, ...toast }]), [pushToasts])

  useEffect(() => {
    setCriticalAlerts((currentAlerts) => {
      const keptAlerts = currentAlerts.filter(
        (alert) => alert.peakCount >= burstThreshold || blockedIpsRef.current.has(alert.ip),
      )
      if (keptAlerts.length === currentAlerts.length) return currentAlerts
      const keptIps = new Set(keptAlerts.map((alert) => alert.ip))
      currentAlerts.forEach((alert) => keptIps.has(alert.ip) || alertedIpsRef.current.delete(alert.ip))
      return keptAlerts
    })
  }, [burstThreshold])

  const registerCriticalAlerts = useCallback(
    (latestLogs, threshold, knownBlockedIps) => {
      const bursts = detectBurstSources(latestLogs, threshold)
      if (bursts.length === 0) return

      const detectedAt = Date.now()
      const newlyDetected = bursts.filter((burst) => !alertedIpsRef.current.has(burst.ip))
      newlyDetected.forEach((burst) => alertedIpsRef.current.add(burst.ip))
      const toastWorthy = newlyDetected.filter((burst) => !knownBlockedIps.has(burst.ip))

      setCriticalAlerts((existingAlerts) => mergeCriticalAlerts(existingAlerts, bursts))
      if (toastWorthy.length > 0) {
        pushToasts(
          toastWorthy.map((burst) => ({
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
      if (blockedIpsRef.current.has(ip) || pendingBlockIpsRef.current.has(ip)) return
      pendingBlockIpsRef.current.add(ip)
      setLocallyBlockedIps((current) => withIp(current, ip))

      try {
        await postBlockIp({ ip, peakCount: alert.peakCount, vendors: alert.vendors })
        pushToasts([{ id: `block-${ip}-${Date.now()}`, variant: 'blockApplied', ip }])
      } catch (blockError) {
        if (blockError.status === HTTP_CONFLICT) {
          pushToasts([{ id: `block-duplicate-${ip}-${Date.now()}`, variant: 'blockDuplicate', ip, reason: blockError.message }])
        } else {
          setLocallyBlockedIps((current) => withoutIp(current, ip))
          pushToasts([{ id: `block-failed-${ip}-${Date.now()}`, variant: 'blockFailed', ip, reason: blockError.message }])
        }
      } finally {
        pendingBlockIpsRef.current.delete(ip)
        setResponseRevision((revision) => revision + 1)
      }
    },
    [pushToasts],
  )

  const unblockMaliciousIp = useCallback(
    async (ip) => {
      if (pendingUnblockIpsRef.current.has(ip)) return false
      pendingUnblockIpsRef.current.add(ip)
      setLocallyBlockedIps((current) => withoutIp(current, ip))
      setLocallyUnblockedIps((current) => withIp(current, ip))

      try {
        await deleteBlockIp(ip)
        pushToasts([{ id: `unblock-${ip}-${Date.now()}`, variant: 'unblockApplied', ip }])
        return true
      } catch (unblockError) {
        if (unblockError.status === HTTP_NOT_FOUND) {
          pushToasts([{ id: `unblock-${ip}-${Date.now()}`, variant: 'unblockApplied', ip }])
          return true
        }
        setLocallyUnblockedIps((current) => withoutIp(current, ip))
        pushToasts([{ id: `unblock-failed-${ip}-${Date.now()}`, variant: 'unblockFailed', ip, reason: unblockError.message }])
        return false
      } finally {
        pendingUnblockIpsRef.current.delete(ip)
        setResponseRevision((revision) => revision + 1)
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
        const latestBlockedIps = toIpSet(payload?.blocked_ips)
        setLogs((previousLogs) => reconcileLogs(previousLogs, latestLogs))
        setMetrics(latestMetrics)
        setServerBlockedIps((current) => (isSameIpSet(current, latestBlockedIps) ? current : latestBlockedIps))
        setLocallyUnblockedIps((current) => {
          if (current.size === 0) return current
          const pending = pendingUnblockIpsRef.current
          let changed = false
          const next = new Set()
          current.forEach((ip) => {
            if (latestBlockedIps.has(ip) || pending.has(ip)) next.add(ip)
            else changed = true
          })
          return changed ? next : current
        })
        setError(null)
        setLastSyncedAt(Date.now())
        registerCriticalAlerts(
          latestLogs,
          resolveBurstThreshold(latestMetrics?.alert_threshold),
          new Set([...latestBlockedIps, ...blockedIpsRef.current]),
        )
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
    blockedIps,
    burstThreshold,
    blockMaliciousIp,
    unblockMaliciousIp,
    responseRevision,
    toasts,
    dismissToast,
    notify,
  }
}

export function useSocData() {
  return useOutletContext()
}
