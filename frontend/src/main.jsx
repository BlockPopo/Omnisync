import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import './index.css'
import App from './App.jsx'
import DashboardOverview from './pages/DashboardOverview.jsx'
import Settings from './pages/Settings.jsx'
import SoarHistory from './pages/SoarHistory.jsx'
import ThreatLogs from './pages/ThreatLogs.jsx'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <BrowserRouter>
      <Routes>
        <Route element={<App />}>
          <Route index element={<DashboardOverview />} />
          <Route path="logs" element={<ThreatLogs />} />
          <Route path="soar" element={<SoarHistory />} />
          <Route path="settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  </StrictMode>,
)
