import type { ReactNode } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router'
import { Toaster } from '@/components/ui/sonner'
import AppShell from '@/components/AppShell'
import { Loading } from '@/components/common'
import { AuthProvider, useAuth } from '@/lib/auth'
import Login from '@/pages/Login'
import Dashboard from '@/pages/Dashboard'
import Scanner from '@/pages/Scanner'
import Investigations from '@/pages/Investigations'
import InvestigationDetail from '@/pages/InvestigationDetail'
import OriginIntel from '@/pages/OriginIntel'
import Campaigns from '@/pages/Campaigns'
import EvidencePage from '@/pages/Evidence'
import Reports from '@/pages/Reports'
import SettingsPage from '@/pages/Settings'

function Protected({ children }: { children: ReactNode }) {
  const { user, ready } = useAuth()
  if (!ready) return <div className="p-8"><Loading /></div>
  return user ? children : <Navigate to="/login" replace />
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<Protected><AppShell /></Protected>}>
            <Route index element={<Dashboard />} />
            <Route path="scanner" element={<Scanner />} />
            <Route path="threats" element={<Investigations mode="threats" />} />
            <Route path="headers" element={<Investigations mode="headers" />} />
            <Route path="investigations/:id" element={<InvestigationDetail />} />
            <Route path="origin" element={<OriginIntel />} />
            <Route path="campaigns" element={<Campaigns />} />
            <Route path="evidence" element={<EvidencePage />} />
            <Route path="reports" element={<Reports />} />
            <Route path="settings" element={<SettingsPage />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
      <Toaster position="bottom-right" />
    </AuthProvider>
  )
}
