import { useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { toast } from 'sonner'
import { AlertTriangle, BadgeCheck, ChevronDown, FileDown, Fingerprint, Loader2, ShieldCheck, ShieldQuestion, ShieldX, Sparkles } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { AuthResult, DemoBadge, Empty, ErrorBox, KV, Loading, RiskBadge, StatusTag } from '@/components/common'
import GraphView from '@/components/GraphView'
import OriginMap from '@/components/OriginMap'
import { api, downloadReport, useApi } from '@/lib/api'
import { AUTH_TEXT, RISK_CLASS, SOURCE_TEXT, TONE_CLASS, fmtBytes, fmtDate } from '@/lib/format'
import type { AuthCheck, Campaign, Evidence, GraphEl, Investigation, Lookup } from '@/lib/types'
import { cn } from '@/lib/utils'

const SEV = { high: 'text-risk-critical', medium: 'text-risk-medium', low: 'text-risk-low', info: 'text-muted-foreground' }

function Details({ label, children }: { label: string; children: React.ReactNode }) {
  const [open, setOpen] = useState(false)
  return (
    <div>
      <button className="flex items-center gap-1 text-xs text-primary hover:underline" onClick={() => setOpen(!open)}>
        <ChevronDown className={cn('size-3.5 transition-transform', open && 'rotate-180')} />{label}
      </button>
      {open && <div className="mt-2">{children}</div>}
    </div>
  )
}

// What each check result means for this particular email, in everyday words.
function explainSpf(r: string, d: string) {
  return ({ pass: `The server that sent this is on ${d}'s list of allowed senders.`,
    fail: `The server that sent this is NOT allowed to send email for ${d}.`,
    softfail: `The server that sent this isn't on ${d}'s list of allowed senders.`,
    neutral: `${d} doesn't say whether this server may send for it.`,
    none: `${d} doesn't publish a list of servers allowed to send its email.` } as Record<string, string>)[r]
    ?? 'This could not be checked.'
}
function explainDkim(r: string, signer?: string) {
  return ({ pass: `It carries a valid digital signature${signer ? ` from ${signer}` : ''}, so it wasn't changed on the way to you.`,
    fail: 'Its digital signature is broken: the email may have been altered or forged.',
    none: "It isn't digitally signed, so we can't confirm it wasn't changed.",
    unverifiable: "Its signature couldn't be checked (the sender may have changed their key since)." } as Record<string, string>)[r]
    ?? 'This could not be checked.'
}
function explainDmarc(r: string, d: string) {
  return ({ pass: `The "From" address you see really belongs to the verified sender, ${d}.`,
    fail: `The "From" address says ${d}, but nothing proves ${d} actually sent it. A common sign of a faked sender.`,
    none: `${d} hasn't set up protection against people faking its address.` } as Record<string, string>)[r]
    ?? 'This could not be checked.'
}

function AuthCard({ title, full, plain, result, explain }: { title: string; full: string; plain: string; result: string; explain: string }) {
  const tone = AUTH_TEXT[result]?.tone ?? 'neutral'
  const Icon = tone === 'good' ? ShieldCheck : tone === 'bad' ? ShieldX : ShieldQuestion
  return (
    <Card size="sm">
      <CardContent className="space-y-1.5">
        <div className="flex items-center justify-between gap-2">
          <div className="text-sm">{plain}: <AuthResult result={result} /></div>
          <Icon className={cn('size-4 shrink-0', tone === 'good' ? 'text-risk-safe' : tone === 'bad' ? 'text-risk-critical' : 'text-muted-foreground')} />
        </div>
        <p className="text-sm text-muted-foreground">{explain}</p>
        <div className="text-[11px] text-muted-foreground/70">{title} · {full}</div>
      </CardContent>
    </Card>
  )
}

type Origin = NonNullable<Investigation['origin']>
const isGeo = (l: Lookup) => l.source.endsWith('(local database)') || l.source === 'Geolocation database'

function geoLine(lookups: Lookup[]): string | null {
  const g = lookups.find((l) => isGeo(l) && l.status === 'ok')
  if (!g) return null
  const r = g.result as Record<string, string | number | null>
  const org = r.as_org ? `${r.as_org}${r.asn ? ` (AS${r.asn})` : ''}` : null
  return [[r.city, r.country].filter(Boolean).join(', '), org].filter(Boolean).join(' · ') || null
}

function allReputation(o: Origin) {
  const rows = [...o.ips.map((e) => [e.ip, e.lookups] as const), ...o.domains.map((e) => [e.domain, e.lookups] as const),
    ...o.urls.map((e) => [e.url, e.lookups] as const)]
  return rows.flatMap(([indicator, ls]) => ls.filter((l) => !isGeo(l)).map((l) => ({ indicator, l })))
}

const lookupCount = (o: Origin) => [...o.ips, ...o.domains, ...o.urls].reduce((n, e) => n + e.lookups.length, 0)

// Plain-language verdict for one reputation lookup.
function verdict(l: Lookup): { text: string; tone: keyof typeof TONE_CLASS } {
  const r = l.result as Record<string, number | undefined>
  if (l.status === 'not_found') return { text: "Not in VirusTotal's dataset (never seen before)", tone: 'neutral' }
  if (l.status === 'error') return { text: l.note, tone: 'warn' }
  if (l.source === 'VirusTotal') {
    const bad = (r.malicious ?? 0) + (r.suspicious ?? 0)
    const total = bad + (r.harmless ?? 0) + (r.undetected ?? 0)
    return bad ? { text: `Flagged by ${r.malicious ?? 0} malicious and ${r.suspicious ?? 0} suspicious of ${total} engines`, tone: 'bad' }
      : { text: `Clean: none of ${total} engines flag it`, tone: 'good' }
  }
  if (l.source === 'AbuseIPDB') {
    const c = r.abuseConfidenceScore ?? 0
    return { text: `Abuse confidence ${c}% · ${r.totalReports ?? 0} reports in 90 days`, tone: c >= 75 ? 'bad' : c >= 25 ? 'warn' : 'good' }
  }
  return { text: l.note, tone: 'neutral' }
}

function ReputationCard({ o }: { o: Origin }) {
  const rep = allReputation(o)
  const providers = [...new Set(rep.map((x) => x.l.source))]
  const results = rep.filter((x) => ['ok', 'not_found', 'error'].includes(x.l.status))
  const providerLine = (p: string) => {
    const ls = rep.filter((x) => x.l.source === p).map((x) => x.l)
    if (ls.every((l) => l.status === 'not_configured')) return { text: 'not configured. Add its API key in backend/.env', tone: 'neutral' as const }
    const done = ls.filter((l) => l.status !== 'skipped' && l.status !== 'not_configured').length
    const skipped = ls.filter((l) => l.status === 'skipped').length
    return { text: `${done} checked${skipped ? `, ${skipped} skipped (free-tier rate limit)` : ''}`, tone: 'good' as const }
  }
  return (
    <Card size="sm"><CardHeader><CardTitle>Reputation</CardTitle>
      <CardDescription>Live threat-intelligence results for the sending IP, domains and links.</CardDescription></CardHeader>
      <CardContent className="space-y-3 text-sm">
        {providers.length > 0 && (
          <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs">{providers.map((p) => {
            const s = providerLine(p)
            return <span key={p}><span className="font-medium">{p}</span>: <span className={TONE_CLASS[s.tone]}>{s.text}</span></span>
          })}</div>
        )}
        {results.length ? (
          <div className="divide-y rounded-lg border">{results.map(({ indicator, l }, i) => {
            const v = verdict(l)
            return (
              <div key={i} className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5 px-3 py-2">
                <span className="min-w-0 max-w-full truncate font-mono text-xs" title={indicator}>{indicator}</span>
                <span className={cn('text-xs', TONE_CLASS[v.tone])}>{l.source}: {v.text}</span>
              </div>)
          })}</div>
        ) : <p className="text-muted-foreground">No reputation results yet{providers.length ? ': the providers above are not configured.' : '.'}</p>}
      </CardContent></Card>
  )
}

function LookupRow({ indicator, l }: { indicator: string; l: Lookup }) {
  const r = Object.entries(l.result).filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && !v.length))
  return (
    <TableRow>
      <TableCell className="max-w-[14rem] truncate font-mono text-xs" title={indicator}>{indicator}</TableCell>
      <TableCell className="whitespace-normal text-xs">{l.source}</TableCell>
      <TableCell><StatusTag status={l.status} />{l.cached && <span className="ml-1 text-[10px] text-muted-foreground">cached</span>}</TableCell>
      <TableCell className="min-w-[14rem] whitespace-normal break-words text-xs">
        {r.length ? r.map(([k, v]) => <span key={k} className="mr-2 inline-block"><span className="text-muted-foreground">{k}:</span> {String(v)}</span>) : l.note}
      </TableCell>
      <TableCell className="text-xs text-muted-foreground">{fmtDate(l.looked_up_at)}</TableCell>
    </TableRow>
  )
}

function Overview({ inv }: { inv: Investigation }) {
  const ai = inv.ai
  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <Card className="lg:col-span-2">
        <CardHeader><CardTitle>How the score was built</CardTitle>
          <CardDescription>{inv.score?.method}</CardDescription></CardHeader>
        <CardContent>
          {inv.score?.breakdown.length ? (
            <Table>
              <TableHeader><TableRow><TableHead>Signal</TableHead><TableHead className="w-16 text-right">Points</TableHead><TableHead>Source</TableHead></TableRow></TableHeader>
              <TableBody>{inv.score.breakdown.map((b, i) => (
                <TableRow key={i}>
                  <TableCell className="whitespace-normal"><div>{b.signal}</div><div className="text-xs text-muted-foreground">{b.evidence}</div></TableCell>
                  <TableCell className="text-right font-mono">+{b.points}</TableCell>
                  <TableCell className="whitespace-normal text-xs text-muted-foreground">{b.source}</TableCell>
                </TableRow>))}
                <TableRow><TableCell className="font-medium">Total (capped at 100)</TableCell><TableCell className="text-right font-mono font-semibold">{inv.risk_score}</TableCell><TableCell /></TableRow>
              </TableBody>
            </Table>
          ) : <p className="text-sm text-muted-foreground">No risk signals were detected.</p>}
        </CardContent>
      </Card>
      <Card>
        <CardHeader><CardTitle>Recommended action</CardTitle></CardHeader>
        <CardContent className="space-y-4 text-sm">
          <p>{inv.recommended_action}</p>
          <div className="space-y-0">
            <KV k="From">{inv.parsed?.from ? `${inv.parsed.from.name} <${inv.parsed.from.address}>` : '—'}</KV>
            <KV k="Reply-To">{inv.parsed?.reply_to.map((r) => r.address).join(', ') || '—'}</KV>
            <KV k="Date">{inv.parsed?.date || '—'}</KV>
            <KV k="Source">{SOURCE_TEXT[inv.source] ?? inv.source}{inv.filename ? ` · ${inv.filename}` : ''}</KV>
            <KV k="Campaign">{inv.campaign_id ?? 'None'}</KV>
          </div>
        </CardContent>
      </Card>
      <Card className="lg:col-span-3">
        <CardHeader><CardTitle className="flex items-center gap-2"><Sparkles className="size-4 text-primary" />AI content analysis</CardTitle>
          <CardDescription>{ai?.source}. Language and context only. Technical verification is done separately above and never by the model.</CardDescription></CardHeader>
        <CardContent className="space-y-3 text-sm">
          {ai?.status !== 'ok' || !ai.result ? (
            <div className="flex items-center gap-2"><StatusTag status={ai?.status ?? 'skipped'} /><span className="text-muted-foreground">{ai?.note}</span></div>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-medium">{ai.result.primary_category}</span>
                <span className="text-muted-foreground">content score {ai.result.threat_score}/100 · {ai.result.confidence} confidence</span>
                {ai.result.prompt_injection_attempt && <span className="flex items-center gap-1 rounded border border-risk-critical/40 px-2 py-0.5 text-xs text-risk-critical"><AlertTriangle className="size-3" />Prompt-injection attempt in email</span>}
                {ai.body_truncated && <span className="text-xs text-risk-medium">Body was truncated for analysis</span>}
              </div>
              <p>{ai.result.summary}</p>
              {ai.result.indicators.length > 0 && (
                <Table>
                  <TableHeader><TableRow><TableHead>Indicator</TableHead><TableHead>Evidence from the email</TableHead><TableHead>Why it matters</TableHead></TableRow></TableHeader>
                  <TableBody>{ai.result.indicators.map((i, k) => (
                    <TableRow key={k}>
                      <TableCell className="text-xs capitalize">{i.type.replaceAll('_', ' ')}</TableCell>
                      <TableCell className="max-w-xs whitespace-normal text-xs">
                        <q>{i.evidence}</q>
                        <div className={cn('mt-1 flex items-center gap-1 text-[10px]', i.evidence_verified ? 'text-risk-safe' : 'text-risk-medium')}>
                          {i.evidence_verified ? <><BadgeCheck className="size-3" />Quote found in email</> : <><AlertTriangle className="size-3" />Quote not found in email; treat with caution</>}
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-normal text-xs">{i.explanation}</TableCell>
                    </TableRow>))}
                  </TableBody>
                </Table>
              )}
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

function HeadersTab({ inv }: { inv: Investigation }) {
  const p = inv.parsed!
  if (p.content_only) return <Empty title="No headers available">This was pasted body text, so authentication and routing cannot be analysed. Upload the original .eml for header forensics.</Empty>
  const a = inv.authentication!
  const from = p.from?.domain ?? 'the sender'
  const spf = a.spf.result, dkim = a.dkim.result, dmarc = a.dmarc.result
  const signer = (a.dkim.signatures as AuthCheck[] | undefined)?.find((s) => s.result === 'pass')?.domain as string | undefined
  const handoff = inv.received?.hops.find((h) => h.trust === 'handoff')
  const verdict =
    dmarc === 'fail' || (spf === 'fail' && dkim !== 'pass')
      ? { tone: 'bad' as const, Icon: ShieldX, text: `This email claims to be from ${from}, but ${from}'s own email checks say it wasn't sent by them. The sender is probably faked.` }
      : dmarc === 'pass'
        ? { tone: 'good' as const, Icon: ShieldCheck, text: `This email really was sent by ${from}. Its sending server, digital signature and sender address all check out.` }
        : [spf, dkim, dmarc].every((r) => r === 'none')
          ? { tone: 'warn' as const, Icon: ShieldQuestion, text: `${from} has no email protection set up, so nobody can confirm who really sent this. Scam domains often look like this.` }
          : { tone: 'warn' as const, Icon: ShieldQuestion, text: `We couldn't fully confirm that ${from} sent this email. Treat the sender as unverified.` }
  const warnings = (inv.header_findings ?? []).filter((f) => f.severity !== 'info')
  return (
    <div className="space-y-4">
      <div className={cn('flex gap-3 rounded-xl border p-4', verdict.tone === 'good' ? 'border-risk-safe/40 bg-risk-safe/5'
        : verdict.tone === 'bad' ? 'border-risk-critical/40 bg-risk-critical/5' : 'border-risk-medium/40 bg-risk-medium/5')}>
        <verdict.Icon className={cn('mt-0.5 size-5 shrink-0', TONE_CLASS[verdict.tone])} />
        <div className="space-y-1">
          <div className="font-medium">Is the sender genuine?</div>
          <p className="text-sm">{verdict.text}</p>
          {handoff && <p className="text-xs text-muted-foreground">Handed to your mail provider ({handoff.by_host}) by {handoff.from_host || 'a server'} at {handoff.ip}.</p>}
          {verdict.tone === 'good' && <p className="text-xs text-muted-foreground">A genuine sender doesn't make an email safe. Check the Threat analysis tab for what the email asks you to do.</p>}
        </div>
      </div>
      <div className="grid gap-3 md:grid-cols-3">
        <AuthCard title="SPF" full="Sender Policy Framework" plain="Sending server allowed" result={spf} explain={explainSpf(spf, a.spf.domain as string ?? from)} />
        <AuthCard title="DKIM" full="DomainKeys Identified Mail" plain="Digital signature" result={dkim} explain={explainDkim(dkim, signer)} />
        <AuthCard title="DMARC" full="Domain-based Message Authentication, Reporting and Conformance" plain="Sender address genuine" result={dmarc} explain={explainDmarc(dmarc, from)} />
      </div>
      <Card size="sm"><CardHeader><CardTitle>Warning signs</CardTitle></CardHeader>
        <CardContent>{warnings.length ? (
          <div className="divide-y">{warnings.map((f, i) => (
            <div key={i} className="flex gap-3 py-2 text-sm">
              <span className={cn('w-16 shrink-0 text-xs font-medium uppercase', SEV[f.severity])}>{f.severity}</span>
              <div><div>{f.title}</div><div className="text-xs text-muted-foreground">{f.detail}</div></div>
            </div>))}</div>
        ) : <p className="text-sm text-muted-foreground">No warning signs found in the sender details, links or attachments.</p>}</CardContent></Card>
      <Details label="Show technical details (for analysts)">
      <div className="space-y-4">
      <p className="text-xs text-muted-foreground">ORIGINX verifies SPF, DKIM and DMARC itself against current DNS and cryptographic signatures.
        Engine results: SPF “{String(a.spf.reason ?? '')}”, DKIM “{String(a.dkim.reason ?? '')}”, DMARC “{String(a.dmarc.reason ?? '')}”.</p>
      {(inv.header_findings ?? []).some((f) => f.severity === 'info') && (
        <Card size="sm"><CardHeader><CardTitle>Informational notes</CardTitle></CardHeader>
          <CardContent className="divide-y">{(inv.header_findings ?? []).filter((f) => f.severity === 'info').map((f, i) => (
            <div key={i} className="py-2 text-sm"><div>{f.title}</div><div className="text-xs text-muted-foreground">{f.detail}</div></div>))}
          </CardContent></Card>
      )}
      {a.reported.length > 0 && (
        <Card size="sm"><CardHeader><CardTitle>Authentication-Results headers (as reported)</CardTitle>
          <CardDescription>Only the topmost header from the mailbox provider that delivered the message is trusted. Lower ones could have been written by the sender.</CardDescription></CardHeader>
          <CardContent className="space-y-2">{a.reported.map((r, i) => (
            <div key={i} className="rounded border p-2 text-xs">
              <div className="mb-1 flex items-center gap-2"><span className="font-medium">{r.authserv_id}</span>
                <span className={r.trusted ? 'text-risk-safe' : 'text-risk-medium'}>{r.trusted ? 'trusted provider header' : 'unverified, informational only'}</span></div>
              <div className="font-mono text-muted-foreground">{Object.entries(r.results).map(([k, v]) => `${k}=${v}`).join('  ') || r.raw.slice(0, 200)}</div>
            </div>))}
          </CardContent></Card>
      )}
      <Card size="sm"><CardHeader><CardTitle>SMTP route (newest hop first)</CardTitle>
        <CardDescription>The handoff hop was recorded by the recipient's own server and is the most reliable. Hops below it are claimed by upstream servers and can be forged.</CardDescription></CardHeader>
        <CardContent>{inv.received?.hops.length ? (
          <Table><TableHeader><TableRow><TableHead>#</TableHead><TableHead>From</TableHead><TableHead>IP</TableHead><TableHead>By</TableHead><TableHead>Time</TableHead><TableHead>Trust</TableHead></TableRow></TableHeader>
            <TableBody>{inv.received.hops.map((h, i) => (
              <TableRow key={i}>
                <TableCell className="text-xs">{i + 1}</TableCell>
                <TableCell className="max-w-48 truncate text-xs" title={h.raw}>{h.from_host || '—'}</TableCell>
                <TableCell className="font-mono text-xs">{h.ip ?? '—'}<div className="text-[10px] text-muted-foreground">{h.ip_class}</div></TableCell>
                <TableCell className="max-w-48 truncate text-xs">{h.by_host}</TableCell>
                <TableCell className="text-xs text-muted-foreground">{fmtDate(h.timestamp)}</TableCell>
                <TableCell className={cn('text-xs', h.trust === 'handoff' ? 'text-primary' : h.trust === 'claimed_upstream' ? 'text-risk-medium' : 'text-muted-foreground')}>
                  {h.trust === 'handoff' ? 'Handoff (reliable)' : h.trust === 'claimed_upstream' ? 'Claimed (forgeable)' : 'Receiver internal'}</TableCell>
              </TableRow>))}</TableBody></Table>
        ) : <p className="text-sm text-muted-foreground">No Received headers.</p>}</CardContent></Card>
      <Details label={`Raw headers (${p.headers.length})`}>
        <pre className="max-h-[480px] overflow-auto rounded-lg border bg-muted/30 p-3 text-[11px] leading-relaxed">{p.headers.map((h) => `${h.name}: ${h.value}`).join('\n')}</pre>
      </Details>
      </div>
      </Details>
    </div>
  )
}

function OriginTab({ inv }: { inv: Investigation }) {
  const o = inv.origin
  if (!o) return <Empty title="No origin data" />
  return (
    <div className="space-y-4">
      <OriginMap points={o.map_points} emptyText={o.ips.length ? 'No mappable public IPs. They are private or documentation addresses, or no geolocation database is configured.' : 'No sending IPs could be extracted from the headers.'} />
      <p className="text-xs text-muted-foreground">{o.disclaimer}</p>
      <Card size="sm"><CardHeader><CardTitle>Infrastructure IPs</CardTitle></CardHeader>
        <CardContent className="space-y-3">{o.ips.length === 0 ? <p className="text-sm text-muted-foreground">None found.</p> : o.ips.map((ip) => (
          <div key={ip.ip} className="rounded-lg border p-3 text-sm">
            <div className="flex flex-wrap items-center gap-2"><span className="font-mono">{ip.ip}</span>
              <span className={cn('rounded px-1.5 text-xs', ip.role === 'handoff' ? 'bg-primary/15 text-primary' : 'bg-risk-medium/15 text-risk-medium')}>{ip.role === 'handoff' ? 'sending server' : 'candidate origin'}</span>
              {geoLine(ip.lookups) && <span className="text-sm">{geoLine(ip.lookups)}</span>}
              {ip.shared_infrastructure && <span className="text-xs text-muted-foreground">· shared provider infrastructure</span>}</div>
            <div className="mt-1 text-xs text-muted-foreground">{ip.basis}{ip.note ? ` · ${ip.note}` : ''}</div>
          </div>))}</CardContent></Card>
      <ReputationCard o={o} />
      <Details label={`Show all ${lookupCount(o)} lookups (technical)`}>
        <Card size="sm"><CardContent>
          <Table><TableHeader><TableRow><TableHead>Indicator</TableHead><TableHead>Source</TableHead><TableHead>Status</TableHead><TableHead>Result</TableHead><TableHead>Checked</TableHead></TableRow></TableHeader>
            <TableBody>
              {o.ips.flatMap((e) => e.lookups.map((l, i) => <LookupRow key={`${e.ip}${i}`} indicator={e.ip} l={l} />))}
              {o.domains.flatMap((e) => e.lookups.map((l, i) => <LookupRow key={`${e.domain}${i}`} indicator={e.domain} l={l} />))}
              {o.urls.flatMap((e) => e.lookups.map((l, i) => <LookupRow key={`${e.url}${i}`} indicator={e.url} l={l} />))}
              {[...o.domains.filter((d) => d.note).map((d) => [d.domain, d.note]), ...o.ips.filter((d) => d.note).map((d) => [d.ip, d.note])].map(([k, n]) => (
                <TableRow key={`n-${k}`}><TableCell className="max-w-[14rem] truncate font-mono text-xs" title={k}>{k}</TableCell><TableCell className="text-xs">—</TableCell><TableCell><StatusTag status="skipped" /></TableCell><TableCell className="whitespace-normal text-xs" colSpan={2}>{n}</TableCell></TableRow>))}
            </TableBody></Table>
        </CardContent></Card>
      </Details>
    </div>
  )
}

const STRENGTH_STYLE = { strong: 'border-risk-critical/40 text-risk-critical', moderate: 'border-risk-medium/40 text-risk-medium',
  weak: 'border-border text-muted-foreground' }

// One shared indicator, said the way a person would say it.
function reason(e: Evidence, attachmentNames: Record<string, string>): string {
  switch (e.type) {
    case 'sha256': return `the same attachment file${attachmentNames[e.value] ? ` (${attachmentNames[e.value]})` : ''}`
    case 'url': return `the same link: ${e.value}`
    case 'domain': return `the same domain: ${e.value}`
    case 'ip': return `the same sending server: ${e.value}`
    case 'content': return `almost the same wording (${e.value} identical phrases)`
    case 'sender': return `the same sender address: ${e.value}`
    case 'display_name': return `the same sender name: "${e.value}"`
    case 'sender_local': return `the same sender username: ${e.value}`
    default: return e.detail
  }
}

function WhyLinked({ inv }: { inv: Investigation }) {
  const { data: c } = useApi<Campaign>(inv.campaign_id ? `/api/campaigns/${inv.campaign_id}` : null)
  if (!inv.campaign_id) {
    return (
      <Card size="sm"><CardContent className="text-sm">
        <div className="font-medium">Not part of any campaign</div>
        <p className="mt-1 text-muted-foreground">None of your other investigations shares enough with this email. A link needs one strong match
          (same attachment or same exact link) or two moderate ones (same domain, sending server or wording).</p>
      </CardContent></Card>
    )
  }
  if (!c) return <Loading />
  const names = Object.fromEntries((inv.parsed?.attachments ?? []).map((a) => [a.sha256, a.filename]))
  const subjects = Object.fromEntries((c.member_details ?? []).map((m) => [m.id, m.subject || m.id]))
  const mine = (c.links ?? []).filter((l) => l.a === inv.id || l.b === inv.id)
  const order = { strong: 0, moderate: 1, weak: 2 }
  return (
    <Card size="sm"><CardContent className="space-y-3 text-sm">
      <div>
        <div className="font-medium">Part of <Link className="text-primary hover:underline" to={`/campaigns?id=${c.id}`}>{c.id}</Link>
          {c.is_demo && <span className="ml-2"><DemoBadge /></span>}</div>
        <p className="text-muted-foreground">{c.members.length} emails in this campaign, {c.confidence.toLowerCase()} confidence. Here is why this email belongs to it:</p>
      </div>
      {mine.map((l) => {
        const other = l.a === inv.id ? l.b : l.a
        return (
          <div key={other} className="rounded-lg border p-3">
            <div className="mb-1.5">Linked to <Link className="font-medium hover:text-primary" to={`/investigations/${other}?tab=campaign`}>{subjects[other] ?? other}</Link>. Both emails have:</div>
            <ul className="space-y-1">{[...l.evidence].sort((x, y) => order[x.strength] - order[y.strength]).map((e, i) => (
              <li key={i} className="flex items-start gap-2">
                <span className={cn('mt-px w-[4.5rem] shrink-0 rounded border px-1 text-center text-[10px] uppercase', STRENGTH_STYLE[e.strength])}>{e.strength}</span>
                <span className="min-w-0 break-words">{reason(e, names)}</span>
              </li>))}</ul>
          </div>)
      })}
      <p className="text-xs text-muted-foreground">Rule: one strong match, or two moderate ones, links two emails. Weak matches only support a link.
        Big shared services (Google, Microsoft, Gmail…) never count.</p>
    </CardContent></Card>
  )
}

function CampaignTab({ inv }: { inv: Investigation }) {
  const g = useApi<{ nodes: GraphEl[]; edges: GraphEl[] }>(`/api/graph?investigation_id=${inv.id}`)
  return (
    <div className="space-y-4">
      <WhyLinked inv={inv} />
      {g.error && <ErrorBox message={g.error} />}
      {g.data && g.data.nodes.length > 1 && (
        <div className="space-y-2">
          <div className="text-sm font-medium">Evidence map</div>
          <p className="text-xs text-muted-foreground">Each email is a rounded square. A shape joined to two emails is something they both contain.
            The dashed lines go to the campaign they belong to. Click anything for details.</p>
          <GraphView nodes={g.data.nodes} edges={g.data.edges} height={420} />
        </div>
      )}
    </div>
  )
}

function EvidenceTab({ inv, reload }: { inv: Investigation; reload: () => void }) {
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<{ status: string; note: string; actual: string | null; attachments: { filename: string; status: string }[] } | null>(null)
  const audit = useApi<{ seq: number; ts: string; action: string; details: Record<string, unknown> }[]>(`/api/investigations/${inv.id}/audit`)
  async function verify() {
    setBusy(true)
    try { setResult(await api(`/api/investigations/${inv.id}/verify-evidence`, { method: 'POST' })); reload(); audit.reload() }
    catch (e) { toast.error((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card size="sm"><CardHeader><CardTitle className="flex items-center gap-2"><Fingerprint className="size-4" />Preserved original</CardTitle></CardHeader>
        <CardContent className="space-y-3 text-sm">
          <KV k="SHA-256"><span className="break-all font-mono text-xs">{inv.evidence.sha256}</span></KV>
          <KV k="Size">{fmtBytes(inv.evidence.size)}</KV>
          <KV k="Stored">{fmtDate(inv.evidence.stored_at)}</KV>
          <KV k="Analysed">{fmtDate(inv.completed_at)}</KV>
          <Button onClick={verify} disabled={busy}>{busy ? <Loader2 className="animate-spin" /> : <ShieldCheck />}Re-verify integrity</Button>
          {result && (
            <div className={cn('rounded-lg border p-3 text-xs', result.status === 'match' ? 'border-risk-safe/40 text-risk-safe' : 'border-risk-critical/40 text-risk-critical')}>
              <div className="font-medium">{result.status === 'match' ? 'Hash matches: the stored file is unchanged' : result.status === 'missing' ? 'Evidence file is missing' : 'HASH MISMATCH: the stored file has changed'}</div>
              {result.attachments.map((a) => <div key={a.filename}>{a.filename}: {a.status}</div>)}
              <div className="mt-1 text-muted-foreground">{result.note}</div>
            </div>
          )}
          {inv.evidence_checks?.length ? <div className="text-xs text-muted-foreground">{inv.evidence_checks.length} previous check(s), last: {inv.evidence_checks.at(-1)!.status} at {fmtDate(inv.evidence_checks.at(-1)!.checked_at)}</div> : null}
        </CardContent></Card>
      <Card size="sm"><CardHeader><CardTitle>Attachments (stored inert, never opened)</CardTitle></CardHeader>
        <CardContent>{inv.parsed?.attachments.length ? inv.parsed.attachments.map((a) => (
          <div key={a.sha256 + a.filename} className="border-b py-2 text-xs last:border-0"><div className="font-medium">{a.filename}</div>
            <div className="text-muted-foreground">{a.content_type} · {fmtBytes(a.size)}</div><div className="break-all font-mono">{a.sha256}</div></div>))
          : <p className="text-sm text-muted-foreground">No attachments.</p>}</CardContent></Card>
      <Card size="sm"><CardHeader><CardTitle>Investigation timeline</CardTitle></CardHeader>
        <CardContent><ol className="space-y-2 border-l pl-4">{inv.timeline.map((t, i) => (
          <li key={i} className="relative text-sm"><span className="absolute -left-[21px] top-1.5 size-2 rounded-full bg-primary" />
            <div className="font-medium">{t.event.replaceAll('_', ' ')}</div><div className="text-xs text-muted-foreground">{fmtDate(t.at)} · {t.detail}</div></li>))}</ol></CardContent></Card>
      <Card size="sm"><CardHeader><CardTitle>Audit trail (append-only, hash-chained)</CardTitle></CardHeader>
        <CardContent>{audit.data?.map((e) => (
          <div key={e.seq} className="flex justify-between border-b py-1.5 text-xs last:border-0"><span><span className="font-mono text-muted-foreground">#{e.seq}</span> {e.action}</span><span className="text-muted-foreground">{fmtDate(e.ts)}</span></div>))}</CardContent></Card>
    </div>
  )
}

function ContentTab({ inv }: { inv: Investigation }) {
  const p = inv.parsed!
  const [view, setView] = useState<'text' | 'html'>(p.body_html_safe ? 'html' : 'text')
  const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`
  const doc = `<!doctype html><html><head>${csp}<style>body{font:14px system-ui;color:#e2e8f0;background:#111827;margin:16px}</style></head><body>${p.body_html_safe}</body></html>`
  return (
    <div className="space-y-4">
      <Card size="sm"><CardHeader><CardTitle>{p.subject || '(no subject)'}</CardTitle>
        <CardDescription>Rendered safely: scripts, images, and link targets are removed, and the frame is sandboxed. Links are shown as text only.</CardDescription></CardHeader>
        <CardContent className="space-y-2">
          {p.body_html_safe && <div className="flex gap-1">{(['html', 'text'] as const).map((v) => <Button key={v} size="xs" variant={view === v ? 'secondary' : 'ghost'} onClick={() => setView(v)}>{v === 'html' ? 'Formatted' : 'Plain text'}</Button>)}</div>}
          {view === 'html' ? <iframe title="Sanitised email body" sandbox="" srcDoc={doc} className="h-[420px] w-full rounded-lg border" />
            : <pre className="max-h-[420px] overflow-auto whitespace-pre-wrap rounded-lg border bg-muted/30 p-3 text-xs">{p.body_text || '(empty)'}</pre>}
        </CardContent></Card>
      <LinksCard inv={inv} />
    </div>
  )
}

const FILE_EXT = /\.(png|jpe?g|gif|webp|svg|ico|bmp|otf|ttf|woff2?|css)(\?|$)/i

// Where the links go, one row per website, instead of a wall of tracking URLs.
function LinksCard({ inv }: { inv: Investigation }) {
  const urls = inv.parsed!.urls
  const linkFindings = (inv.header_findings ?? []).filter((f) =>
    ['link_text_mismatch', 'ip_literal_url', 'url_shortener', 'punycode_url', 'userinfo_url', 'lookalike_url'].includes(f.id))
  const sites = new Map<string, { clicks: number; files: number; shownAs: Set<string>; warnings: string[]; decoy: boolean }>()
  const allShownText = urls.flatMap((u) => u.link_texts).join(' ').toLowerCase()
  for (const u of urls) {
    const host = u.domain || '(no host)'
    const s = sites.get(host) ?? { clicks: 0, files: 0, shownAs: new Set<string>(), warnings: [], decoy: true }
    if (FILE_EXT.test(u.url.split('#')[0])) s.files++
    else s.clicks++
    u.link_texts.forEach((t) => t && s.shownAs.add(t))
    // an address that only appears as the visible text of another link is a disguise, not a destination
    s.decoy &&= !u.sources.includes('html_link') && allShownText.includes(host)
    sites.set(host, s)
  }
  for (const f of linkFindings) for (const [host, s] of sites) {
    // "Text says X but the link goes to Y": only Y is the dangerous destination
    const hit = f.id === 'link_text_mismatch' ? f.detail.includes(`goes to ${host}`) : f.detail.includes(host)
    if (hit && !s.warnings.includes(f.title)) s.warnings.push(f.title)
  }
  const rows = [...sites].sort(([, a], [, b]) => b.warnings.length - a.warnings.length || b.clicks - a.clicks)
  return (
    <Card size="sm"><CardHeader><CardTitle>Where the links go</CardTitle>
      <CardDescription>{urls.length ? `${urls.length} links and embedded files point to ${sites.size} website${sites.size === 1 ? '' : 's'}. ORIGINX never opens them.` : 'This email contains no links.'}</CardDescription></CardHeader>
      {urls.length > 0 && (
        <CardContent className="space-y-3">
          <div className="divide-y rounded-lg border">{rows.map(([host, s]) => (
            <div key={host} className="space-y-0.5 px-3 py-2 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-x-3">
                <span className={cn('break-all font-mono text-xs', s.warnings.length && 'text-risk-critical')}>{host}</span>
                <span className="text-xs text-muted-foreground">
                  {s.decoy ? 'only shown as text, not where any link goes'
                    : [s.clicks && `${s.clicks} clickable link${s.clicks > 1 ? 's' : ''}`, s.files && `${s.files} image${s.files > 1 ? 's' : ''}/file${s.files > 1 ? 's' : ''}`].filter(Boolean).join(' · ')}
                </span>
              </div>
              {s.warnings.map((w) => <div key={w} className="flex items-center gap-1 text-xs text-risk-critical"><AlertTriangle className="size-3" />{w}</div>)}
              {s.shownAs.size > 0 && <div className="truncate text-xs text-muted-foreground">Shown in the email as: “{[...s.shownAs].slice(0, 3).join('”, “')}”</div>}
            </div>))}
          </div>
          {linkFindings.length === 0 && <p className="text-xs text-muted-foreground">No link warning signs: no disguised links, raw IP addresses, shorteners or lookalike websites.</p>}
          <Details label={`Show all ${urls.length} full addresses`}>
            <div className="space-y-1.5">{urls.map((u) => (
              <div key={u.url} className="text-xs"><div className="break-all font-mono text-muted-foreground">{u.url}</div>
                {u.link_texts.length > 0 && <div className="text-muted-foreground/70">shown as: “{u.link_texts.join('”, “')}”</div>}</div>))}</div>
          </Details>
        </CardContent>
      )}
    </Card>
  )
}

export default function InvestigationDetail() {
  const { id } = useParams()
  const [params, setParams] = useSearchParams()
  const { data: inv, error, loading, reload } = useApi<Investigation>(`/api/investigations/${id}`)
  const [busy, setBusy] = useState(false)

  if (loading && !inv) return <Loading label="Loading investigation" />
  if (error) return <ErrorBox message={error} />
  if (!inv) return null

  async function report() {
    setBusy(true)
    try { const r = await api<{ id: string }>(`/api/investigations/${inv!.id}/report`, { method: 'POST' }); await downloadReport(r.id); toast.success('Forensic report generated') }
    catch (e) { toast.error((e as Error).message) } finally { setBusy(false) }
  }

  const tab = params.get('tab') ?? 'overview'
  return (
    <>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="mb-1 flex items-center gap-2 font-mono text-xs text-muted-foreground">{inv.id}{inv.is_demo && <DemoBadge />}</div>
          <h1 className="truncate text-xl font-semibold">{inv.parsed?.subject || '(no subject)'}</h1>
          <div className="mt-1 text-sm text-muted-foreground">{inv.parsed?.from?.address ?? (inv.parsed?.content_only ? 'Pasted content (no headers)' : 'Unknown sender')} · {fmtDate(inv.created_at)}</div>
        </div>
        <div className="flex items-center gap-3">
          {inv.risk_level && (
            <div className={cn('rounded-xl border px-4 py-2 text-center', RISK_CLASS[inv.risk_level])}>
              <div className="text-2xl font-semibold tabular-nums leading-none">{inv.risk_score}</div>
              <div className="mt-1 text-xs font-medium">{inv.risk_level}</div>
            </div>
          )}
          <div className="space-y-1.5">
            <div className="text-sm font-medium">{inv.category}</div>
            <Button size="sm" onClick={report} disabled={busy || inv.status !== 'completed'}>{busy ? <Loader2 className="animate-spin" /> : <FileDown />}Download PDF report</Button>
          </div>
        </div>
      </div>
      {inv.status === 'failed' && <div className="mb-4"><ErrorBox message={inv.error ?? 'Analysis failed'} /></div>}
      {inv.status === 'completed' && (
        <Tabs value={tab} onValueChange={(v) => setParams({ tab: String(v) }, { replace: true })}>
          <TabsList className="flex-wrap">
            {[['overview', 'Threat analysis'], ['headers', 'Header forensics'], ['origin', 'Origin intelligence'], ['campaign', 'Campaign links'], ['evidence', 'Evidence'], ['content', 'Email content']].map(([v, l]) =>
              <TabsTrigger key={v} value={v}>{l}</TabsTrigger>)}
          </TabsList>
          <div className="mt-3">
            <TabsContent value="overview"><Overview inv={inv} /></TabsContent>
            <TabsContent value="headers"><HeadersTab inv={inv} /></TabsContent>
            <TabsContent value="origin"><OriginTab inv={inv} /></TabsContent>
            <TabsContent value="campaign"><CampaignTab inv={inv} /></TabsContent>
            <TabsContent value="evidence"><EvidenceTab inv={inv} reload={reload} /></TabsContent>
            <TabsContent value="content"><ContentTab inv={inv} /></TabsContent>
          </div>
        </Tabs>
      )}
      {inv.status !== 'completed' && <div className="text-sm text-muted-foreground"><RiskBadge level={null} /> Evidence ID {inv.evidence.sha256}</div>}
    </>
  )
}
