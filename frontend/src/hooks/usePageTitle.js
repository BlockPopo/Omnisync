import { useEffect } from 'react'

const APP_TITLE = 'OmniSync SOC Dashboard'

export function usePageTitle(pageTitle) {
  useEffect(() => {
    document.title = `${pageTitle} · ${APP_TITLE}`
    return () => {
      document.title = APP_TITLE
    }
  }, [pageTitle])
}
