import { useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router'
import { Activity, FileSearch, FileText, Fingerprint, Globe2, LayoutDashboard, LogOut, Menu, Network, ScanLine, Settings, ShieldAlert, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Logo } from '@/components/common'
import { useAuth } from '@/lib/auth'
import { cn } from '@/lib/utils'

const NAV = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/scanner', label: 'Email Scanner', icon: ScanLine },
  { to: '/threats', label: 'Threat Analysis', icon: ShieldAlert },
  { to: '/headers', label: 'Header Forensics', icon: FileSearch },
  { to: '/origin', label: 'Origin Intelligence', icon: Globe2 },
  { to: '/campaigns', label: 'Campaign Graph', icon: Network },
  { to: '/evidence', label: 'Digital Evidence', icon: Fingerprint },
  { to: '/reports', label: 'Forensic Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
]

export default function AppShell() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)

  const sidebar = (
    <aside className="flex h-full w-60 flex-col border-r border-sidebar-border bg-sidebar">
      <div className="flex h-16 items-center justify-between px-4">
        <Logo />
        <button className="md:hidden" onClick={() => setOpen(false)} aria-label="Close menu"><X className="size-5" /></button>
      </div>
      <nav className="flex-1 space-y-0.5 px-2 py-2">
        {NAV.map(({ to, label, icon: Icon, end }) => (
          <NavLink key={to} to={to} end={end} onClick={() => setOpen(false)}
            className={({ isActive }) => cn('flex items-center gap-3 rounded-md px-3 py-2 text-sm text-sidebar-foreground/75 transition-colors hover:bg-sidebar-accent hover:text-sidebar-accent-foreground',
              isActive && 'bg-gradient-to-r from-ion/15 to-transparent font-medium text-sidebar-accent-foreground shadow-[inset_2px_0_0_var(--ion)] [&_svg]:text-ion [&_svg]:drop-shadow-[0_0_6px_var(--ion)]')}>
            <Icon className="size-4" />{label}
          </NavLink>
        ))}
      </nav>
      <div className="border-t border-sidebar-border p-3">
        <div className="mb-2 flex items-center gap-2 px-1 text-xs text-muted-foreground">
          <Activity className="size-3.5 text-risk-safe" />
          <span className="truncate">{user?.email}</span>
        </div>
        <Button variant="ghost" size="sm" className="w-full justify-start"
          onClick={async () => { await logout(); navigate('/login') }}>
          <LogOut />Sign out
        </Button>
      </div>
    </aside>
  )

  return (
    <div className="flex min-h-svh">
      <div className="sticky top-0 hidden h-svh md:block">{sidebar}</div>
      {open && <div className="fixed inset-0 z-40 bg-black/60 md:hidden" onClick={() => setOpen(false)}><div className="h-full w-60" onClick={(e) => e.stopPropagation()}>{sidebar}</div></div>}
      <div className="min-w-0 flex-1">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b bg-background/85 px-4 backdrop-blur md:hidden">
          <button onClick={() => setOpen(true)} aria-label="Open menu"><Menu className="size-5" /></button>
          <Logo compact />
        </header>
        <main className="mx-auto max-w-[1400px] px-4 py-6 md:px-8 md:py-8"><Outlet /></main>
      </div>
    </div>
  )
}
