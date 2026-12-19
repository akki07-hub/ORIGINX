import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { Link2, Link2Off, Loader2, ShieldCheck } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { DemoBadge, Empty, ErrorBox, Loading, PageHeader } from '@/components/common'
import { api, useApi } from '@/lib/api'
import { fmtDate } from '@/lib/format'
import type { Summary } from '@/lib/types'

type AuditResp = { entries: { seq: number; ts: string; action: string; investigation_id: string | null; hash: string }[]
  chain: { valid: boolean; entries_checked: number; first_invalid_seq: number | null } }

export default function EvidencePage() {
  const list = useApi<{ total: number; items: Summary[] }>('/api/investigations?limit=100')
  const audit = useApi<AuditResp>('/api/audit')
  const [checks, setChecks] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState<string | null>(null)

  async function verify(id: string) {
    setBusy(id)
    try {
      const r = await api<{ status: string }>(`/api/investigations/${id}/verify-evidence`, { method: 'POST' })
      setChecks((c) => ({ ...c, [id]: r.status }))
      r.status === 'match' ? toast.success(`${id}: hash matches`) : toast.error(`${id}: ${r.status}`)
      audit.reload()
    } catch (e) { toast.error((e as Error).message) } finally { setBusy(null) }
  }

  if (list.loading && !list.data) return <Loading />
  if (list.error) return <ErrorBox message={list.error} />
  const chain = audit.data?.chain
  return (
    <>
      <PageHeader title="Digital Evidence" subtitle="Original emails are stored byte-for-byte outside the database and addressed by SHA-256." />
      <p className="mb-4 text-xs text-muted-foreground">A matching hash proves the stored file is unchanged since upload. It does not prove the email is authentic, and it does not by itself establish legal chain of custody.</p>
      <div className="grid gap-4 xl:grid-cols-[1fr_380px]">
        <Card size="sm"><CardHeader><CardTitle>Evidence register</CardTitle></CardHeader>
          <CardContent>{!list.data?.items.length ? <Empty title="No evidence stored yet" /> : (
            <Table><TableHeader><TableRow><TableHead>Investigation</TableHead><TableHead>SHA-256</TableHead><TableHead>Stored</TableHead><TableHead /></TableRow></TableHeader>
              <TableBody>{list.data.items.map((s) => (
                <TableRow key={s.id}>
                  <TableCell className="max-w-64"><Link to={`/investigations/${s.id}?tab=evidence`} className="block truncate text-sm hover:text-primary">{s.subject || '(no subject)'}</Link>
                    <div className="flex items-center gap-1 font-mono text-[11px] text-muted-foreground">{s.is_demo && <DemoBadge />}{s.id}</div></TableCell>
                  <TableCell className="font-mono text-[11px]" title={s.sha256}>{s.sha256.slice(0, 24)}…</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{fmtDate(s.created_at)}</TableCell>
                  <TableCell className="text-right">
                    {checks[s.id] && <span className={`mr-2 text-xs ${checks[s.id] === 'match' ? 'text-risk-safe' : 'text-risk-critical'}`}>{checks[s.id]}</span>}
                    <Button size="sm" variant="outline" onClick={() => verify(s.id)} disabled={busy !== null}>
                      {busy === s.id ? <Loader2 className="animate-spin" /> : <ShieldCheck />}Verify</Button>
                  </TableCell>
                </TableRow>))}</TableBody></Table>)}
          </CardContent></Card>
        <Card size="sm"><CardHeader><CardTitle>Audit log</CardTitle>
          <CardDescription>Append-only. Each entry's hash covers the previous one, so editing or deleting any entry breaks the chain.</CardDescription></CardHeader>
          <CardContent>
            {audit.error && <ErrorBox message={audit.error} />}
            {chain && <div className={`mb-3 flex items-center gap-2 rounded-lg border p-2 text-sm ${chain.valid ? 'border-risk-safe/40 text-risk-safe' : 'border-risk-critical/40 text-risk-critical'}`}>
              {chain.valid ? <Link2 className="size-4" /> : <Link2Off className="size-4" />}
              {chain.valid ? `Chain intact: ${chain.entries_checked} entries verified` : `Chain broken at entry #${chain.first_invalid_seq}`}</div>}
            <div className="max-h-[560px] overflow-auto">{audit.data?.entries.map((e) => (
              <div key={e.seq} className="border-b py-1.5 text-xs last:border-0">
                <div className="flex justify-between"><span><span className="font-mono text-muted-foreground">#{e.seq}</span> {e.action}</span><span className="text-muted-foreground">{fmtDate(e.ts)}</span></div>
                <div className="truncate font-mono text-[10px] text-muted-foreground">{e.investigation_id ?? ''} {e.hash.slice(0, 16)}…</div>
              </div>))}</div>
          </CardContent></Card>
      </div>
    </>
  )
}
