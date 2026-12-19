import { useState } from 'react'
import { useNavigate } from 'react-router'
import { ChevronLeft, ChevronRight, FileText, Inbox as InboxIcon, Loader2, Paperclip, RefreshCw, Search, ShieldAlert,
  ShieldCheck, ShieldQuestion, ShieldX } from 'lucide-react'
import { DemoBadge, ErrorBox, RiskBadge } from '@/components/common'
import { useApi } from '@/lib/api'
import { RISK_HEX } from '@/lib/format'
import type { RiskLevel, Summary } from '@/lib/types'
import { cn } from '@/lib/utils'

const PAGE = 15
const TABS = [
  { key: 'all', label: 'All emails', icon: InboxIcon, levels: '' },
  { key: 'threats', label: 'Threats', icon: ShieldAlert, levels: 'Medium,High,Critical' },
  { key: 'safe', label: 'Safe', icon: ShieldCheck, levels: 'Safe' },
] as const
const SHIELD: Record<RiskLevel, typeof ShieldX> = { Safe: ShieldCheck, Low: ShieldQuestion, Medium: ShieldAlert, High: ShieldX, Critical: ShieldX }

// Inbox-style date: time for today, "19 Dec" this year, otherwise the full date.
function shortDate(iso?: string | null) {
  if (!iso) return ''
  const d = new Date(iso), now = new Date()
  if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
  if (d.getFullYear() === now.getFullYear()) return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
  return d.toLocaleDateString()
}

function Row({ s }: { s: Summary }) {
  const navigate = useNavigate()
  const level = s.risk_level
  const Shield = level ? SHIELD[level] : ShieldQuestion
  const attention = level && level !== 'Safe' && level !== 'Low'  // bold rows are the ones that need a look, like unread mail
  const sender = s.from?.name || s.from?.address || (s.content_only ? 'Pasted text' : 'Unknown sender')
  return (
    <button onClick={() => navigate(`/investigations/${s.id}`)}
      className={cn('group relative grid w-full grid-cols-[auto_1fr_auto] items-start gap-x-3 border-b px-3 py-2.5 text-left transition-colors last:border-0 hover:bg-accent/70 focus-visible:bg-accent/70 md:grid-cols-[auto_13rem_1fr_auto]',
        !attention && 'bg-white/[0.015]')}>
      <span className="absolute inset-y-0 left-0 w-[3px]" style={{ background: level ? RISK_HEX[level] : 'transparent' }} aria-hidden />
      <Shield className="mt-0.5 size-4 shrink-0" style={{ color: level ? RISK_HEX[level] : undefined }} aria-label={level ?? 'Not scored'} />
      <span className={cn('truncate text-sm md:pt-px', attention ? 'font-semibold text-foreground' : 'text-foreground/80')} title={s.from?.address}>{sender}</span>
      <span className="col-span-3 min-w-0 md:col-span-1 md:col-start-3 md:row-start-1">
        <span className="block truncate text-sm">
          <span className={attention ? 'font-semibold text-foreground' : 'text-foreground/85'}>{s.subject || '(no subject)'}</span>
          {s.snippet && <span className="text-muted-foreground"> – {s.snippet}</span>}
        </span>
        {(s.attachments?.length ?? 0) > 0 && (
          <span className="mt-1.5 flex flex-wrap gap-1.5">
            {s.attachments!.map((a) => {
              const pdf = /\.pdf$/i.test(a)
              return (
                <span key={a} className="inline-flex max-w-56 items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs text-foreground/85">
                  {pdf ? <FileText className="size-3.5 shrink-0 text-flare" /> : <Paperclip className="size-3.5 shrink-0 text-muted-foreground" />}
                  <span className="truncate">{a}</span>
                </span>)
            })}
          </span>
        )}
      </span>
      <span className="col-start-3 row-start-1 flex items-center gap-2 md:col-start-4">
        {s.is_demo && <DemoBadge />}
        {s.status === 'processing' ? <span className="flex items-center gap-1 text-xs text-muted-foreground"><Loader2 className="size-3 animate-spin" />Analysing</span>
          : s.status === 'failed' ? <span className="text-xs text-risk-critical">Analysis failed</span>
            : <RiskBadge level={level} score={s.risk_score} className="hidden sm:inline-flex" />}
        <span className={cn('w-14 text-right text-xs tabular-nums', attention ? 'font-semibold text-foreground' : 'text-muted-foreground')}>
          {shortDate(s.email_date || s.created_at)}</span>
      </span>
    </button>
  )
}

export default function Inbox({ counts }: { counts: { all: number; threats: number; safe: number } }) {
  const [tab, setTab] = useState<(typeof TABS)[number]['key']>('all')
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const [offset, setOffset] = useState(0)
  const levels = TABS.find((t) => t.key === tab)!.levels
  const params = new URLSearchParams({ limit: String(PAGE), offset: String(offset), q: query })
  if (levels) params.set('risk_level', levels)
  const { data, error, loading, reload } = useApi<{ total: number; items: Summary[] }>(`/api/investigations?${params}`)

  return (
    <section className="overflow-hidden rounded-2xl border bg-card backdrop-blur" aria-label="Investigated emails">
      <div className="flex flex-wrap items-center gap-2 border-b px-3 py-2">
        <form className="flex min-w-56 flex-1 items-center gap-2 rounded-full bg-muted px-3.5 py-1.5 focus-within:ring-2 focus-within:ring-ring/50"
          onSubmit={(e) => { e.preventDefault(); setOffset(0); setQuery(q) }}>
          <Search className="size-4 text-muted-foreground" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search by sender or subject" aria-label="Search investigated emails"
            className="w-full bg-transparent text-sm outline-none placeholder:text-muted-foreground" />
        </form>
        <button onClick={reload} className="rounded-full p-2 text-muted-foreground hover:bg-accent hover:text-foreground" aria-label="Refresh"><RefreshCw className="size-4" /></button>
        {data && (
          <div className="ml-auto flex items-center gap-1 text-xs text-muted-foreground">
            <span className="tabular-nums">{data.total ? `${offset + 1}–${Math.min(offset + PAGE, data.total)} of ${data.total}` : '0 of 0'}</span>
            <button className="rounded-full p-1.5 hover:bg-accent disabled:opacity-30" disabled={offset === 0} onClick={() => setOffset(offset - PAGE)} aria-label="Newer"><ChevronLeft className="size-4" /></button>
            <button className="rounded-full p-1.5 hover:bg-accent disabled:opacity-30" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)} aria-label="Older"><ChevronRight className="size-4" /></button>
          </div>
        )}
      </div>
      <div className="flex border-b" role="tablist">
        {TABS.map((t) => (
          <button key={t.key} role="tab" aria-selected={tab === t.key} onClick={() => { setTab(t.key); setOffset(0) }}
            className={cn('flex flex-1 items-center gap-2.5 border-b-2 px-4 py-3 text-sm transition-colors sm:flex-none sm:min-w-44',
              tab === t.key ? 'border-ion font-medium text-ion' : 'border-transparent text-muted-foreground hover:bg-accent/50 hover:text-foreground')}>
            <t.icon className="size-4" />{t.label}
            <span className={cn('ml-auto rounded-full px-1.5 text-[11px] tabular-nums sm:ml-0', tab === t.key ? 'bg-ion/15' : 'bg-muted')}>{counts[t.key]}</span>
          </button>
        ))}
      </div>
      {error && <div className="p-3"><ErrorBox message={error} /></div>}
      {loading && !data ? <div className="p-6 text-sm text-muted-foreground">Loading…</div>
        : data && data.items.length === 0 ? (
          <div className="p-10 text-center text-sm text-muted-foreground">
            {query ? `No investigated emails match “${query}”.` : tab === 'threats' ? 'No threats found. Every investigated email looks low-risk.' : 'No emails here yet.'}
          </div>
        ) : <div>{data?.items.map((s) => <Row key={s.id} s={s} />)}</div>}
    </section>
  )
}
