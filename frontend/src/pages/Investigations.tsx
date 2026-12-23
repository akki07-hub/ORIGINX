import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { ChevronLeft, ChevronRight, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { AuthResult, DemoBadge, Empty, ErrorBox, LinkButton, Loading, PageHeader, RiskBadge } from '@/components/common'
import { useApi } from '@/lib/api'
import { SOURCE_TEXT, fmtDate } from '@/lib/format'
import type { Summary } from '@/lib/types'

const PAGE = 25
export const selectClass = 'h-8 rounded-lg border border-input bg-input/30 px-2 text-sm outline-none focus-visible:ring-3 focus-visible:ring-ring/50'

export default function Investigations({ mode }: { mode: 'threats' | 'headers' }) {
  const navigate = useNavigate()
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const [risk, setRisk] = useState('')
  const [source, setSource] = useState('')
  const [offset, setOffset] = useState(0)
  const params = new URLSearchParams({ q: query, limit: String(PAGE), offset: String(offset) })
  if (risk) params.set('risk_level', risk)
  if (source) params.set('source', source)
  const { data, error, loading } = useApi<{ total: number; items: Summary[] }>(`/api/investigations?${params}`)
  const tab = mode === 'headers' ? '?tab=headers' : ''

  return (
    <>
      <PageHeader title={mode === 'threats' ? 'Threat Analysis' : 'Header Forensics'}
        subtitle={mode === 'threats' ? 'All investigations with their verdicts. Open one for the full explanation.'
          : 'Authentication results verified by ORIGINX. Open one for hop-by-hop routing and raw headers.'} />
      <Card size="sm">
        <CardContent className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <form className="flex min-w-60 flex-1 gap-2" onSubmit={(e) => { e.preventDefault(); setOffset(0); setQuery(q) }}>
              <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search subject, sender, ID or SHA-256" />
              <Button type="submit" variant="outline"><Search />Search</Button>
            </form>
            <select aria-label="Risk level" className={selectClass} value={risk} onChange={(e) => { setRisk(e.target.value); setOffset(0) }}>
              <option value="">All risk levels</option>
              {['Critical', 'High', 'Medium', 'Low', 'Safe'].map((r) => <option key={r}>{r}</option>)}
            </select>
            <select aria-label="Source" className={selectClass} value={source} onChange={(e) => { setSource(e.target.value); setOffset(0) }}>
              <option value="">All sources</option>
              {Object.entries(SOURCE_TEXT).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </div>
          {error && <ErrorBox message={error} />}
          {loading && !data ? <Loading /> : data && data.items.length === 0 ? (
            <Empty title={query || risk || source ? 'No matching investigations' : 'Nothing investigated yet'}>
              {!(query || risk || source) && <LinkButton to="/scanner" className="mt-3">Investigate an email</LinkButton>}
            </Empty>
          ) : data && (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    {mode === 'threats' && <TableHead>Risk</TableHead>}
                    <TableHead>Email</TableHead>
                    {mode === 'threats' ? <><TableHead>Category</TableHead><TableHead>Campaign</TableHead></>
                      : <><TableHead>SPF</TableHead><TableHead>DKIM</TableHead><TableHead>DMARC</TableHead></>}
                    <TableHead>Source</TableHead><TableHead>Received</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.items.map((s) => (
                    <TableRow key={s.id} className="cursor-pointer" onClick={() => navigate(`/investigations/${s.id}${tab}`)}>
                      {mode === 'threats' && <TableCell><RiskBadge level={s.risk_level} score={s.risk_score} /></TableCell>}
                      <TableCell className="max-w-[420px]">
                        <Link to={`/investigations/${s.id}${tab}`} className="block truncate font-medium hover:text-primary" onClick={(e) => e.stopPropagation()}>
                          {s.subject || '(no subject)'}
                        </Link>
                        <div className="flex items-center gap-2 truncate text-xs text-muted-foreground">
                          {s.is_demo && <DemoBadge />}{s.from?.address ?? (s.content_only ? 'Pasted content' : 'unknown')}<span className="ml-2 font-mono">{s.id}</span>
                        </div>
                      </TableCell>
                      {mode === 'threats' ? (
                        <><TableCell className="text-sm">{s.status === 'failed' ? <span className="text-risk-critical">Analysis failed</span> : s.category}</TableCell>
                          <TableCell className="font-mono text-xs">{s.campaign_id ?? '—'}</TableCell></>
                      ) : (
                        <><TableCell><AuthResult result={s.auth.spf} /></TableCell><TableCell><AuthResult result={s.auth.dkim} /></TableCell>
                          <TableCell><AuthResult result={s.auth.dmarc} /></TableCell></>
                      )}
                      <TableCell className="text-xs">{SOURCE_TEXT[s.source] ?? s.source}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">{fmtDate(s.created_at)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <div className="flex items-center justify-between text-xs text-muted-foreground">
                <span>{offset + 1}–{Math.min(offset + PAGE, data.total)} of {data.total}</span>
                <div className="flex gap-1">
                  <Button size="sm" variant="outline" disabled={offset === 0} onClick={() => setOffset(offset - PAGE)}><ChevronLeft />Prev</Button>
                  <Button size="sm" variant="outline" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Next<ChevronRight /></Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </>
  )
}
