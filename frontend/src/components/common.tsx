import type { ReactNode } from 'react'
import { Link } from 'react-router'
import type { VariantProps } from 'class-variance-authority'
import { AlertTriangle, FlaskConical, Inbox, Loader2 } from 'lucide-react'
import { buttonVariants } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { AUTH_TEXT, RISK_CLASS, STATUS_TEXT, TONE_CLASS } from '@/lib/format'
import type { RiskLevel } from '@/lib/types'

export function LinkButton({ to, variant = 'default', size = 'default', className, children }:
  { to: string; children: ReactNode; className?: string } & VariantProps<typeof buttonVariants>) {
  return <Link to={to} className={cn(buttonVariants({ variant, size }), className)}>{children}</Link>
}

/** The ORIGINX wordmark: the X carries the logo's cyan slash. */
export function Wordmark({ className }: { className?: string }) {
  return (
    <span className={cn('font-display font-bold tracking-[0.14em] text-foreground', className)} aria-label="ORIGINX">
      ORIGIN<span className="bg-[linear-gradient(118deg,var(--signal)_52%,var(--ion)_52%)] bg-clip-text text-transparent">X</span>
    </span>
  )
}

export function Logo({ compact = false, size = 'md' }: { compact?: boolean; size?: 'md' | 'lg' }) {
  return (
    <div className="flex items-center gap-2.5">
      <img src="/logo-mark.svg" alt={compact ? 'ORIGINX' : ''} className={cn('shrink-0 drop-shadow-[0_0_10px_rgb(56_225_255/35%)]', size === 'lg' ? 'size-14' : 'size-9')} />
      {!compact && (
        <div className="leading-tight">
          <Wordmark className={size === 'lg' ? 'text-3xl' : 'text-[17px]'} />
          <div className={cn('text-muted-foreground', size === 'lg' ? 'mt-1 text-sm' : 'text-[10px]')}>Trace the Origin. Expose the Threat.</div>
        </div>
      )}
    </div>
  )
}

export function RiskBadge({ level, score, className }: { level?: RiskLevel | null; score?: number | null; className?: string }) {
  if (!level) return <span className="text-xs text-muted-foreground">—</span>
  return (
    <span className={cn('inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium', RISK_CLASS[level], className)}>
      <span className="size-1.5 rounded-full bg-current" />
      {level}{score != null && <span className="font-mono opacity-80">{score}</span>}
    </span>
  )
}

export function AuthResult({ result, label }: { result?: string; label?: string }) {
  const t = AUTH_TEXT[result ?? 'skipped'] ?? { label: result ?? '—', tone: 'neutral' as const }
  return (
    <span className={cn('text-xs font-medium', TONE_CLASS[t.tone])}>
      {label && <span className="mr-1 text-muted-foreground">{label}</span>}{t.label}
    </span>
  )
}

export function StatusTag({ status }: { status: string }) {
  const tone = status === 'ok' ? 'text-risk-safe border-risk-safe/30' : status === 'error' ? 'text-risk-critical border-risk-critical/30'
    : 'text-muted-foreground border-border'
  return <span className={cn('rounded border px-1.5 py-px text-[11px]', tone)}>{STATUS_TEXT[status] ?? status}</span>
}

export function DemoBadge() {
  return (
    <span title="Synthetic demonstration data — not real evidence"
      className="inline-flex items-center gap-1 rounded border border-amber-400/30 bg-amber-400/10 px-1.5 py-px text-[10px] font-medium uppercase tracking-wide text-amber-300">
      <FlaskConical className="size-3" />Demo
    </span>
  )
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted-foreground">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  )
}

export function Loading({ label = 'Loading' }: { label?: string }) {
  return <div className="flex items-center gap-2 py-10 text-sm text-muted-foreground"><Loader2 className="size-4 animate-spin" />{label}…</div>
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <div className="flex items-start gap-2 rounded-lg border border-risk-critical/30 bg-risk-critical/10 p-3 text-sm text-risk-critical">
      <AlertTriangle className="mt-0.5 size-4 shrink-0" />{message}
    </div>
  )
}

export function Empty({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed px-6 py-12 text-center">
      <div className="text-muted-foreground">{icon ?? <Inbox className="size-8" />}</div>
      <div className="font-medium">{title}</div>
      {children && <div className="max-w-md text-sm text-muted-foreground">{children}</div>}
    </div>
  )
}

export function KV({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[minmax(72px,32%)_1fr] gap-3 border-b border-border/60 py-2 text-sm last:border-0">
      <div className="text-muted-foreground">{k}</div>
      <div className="min-w-0 break-words">{children}</div>
    </div>
  )
}
