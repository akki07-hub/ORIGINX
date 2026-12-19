import { useMemo } from 'react'
import { Link, useSearchParams } from 'react-router'
import { Network } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { DemoBadge, Empty, ErrorBox, Loading, PageHeader, RiskBadge } from '@/components/common'
import GraphView from '@/components/GraphView'
import { useApi } from '@/lib/api'
import { fmtDate } from '@/lib/format'
import type { Campaign, GraphEl } from '@/lib/types'
import { cn } from '@/lib/utils'

const STRENGTH = { strong: 'text-risk-critical', moderate: 'text-risk-medium', weak: 'text-muted-foreground' }

function CampaignDetail({ id }: { id: string }) {
  const { data: c, error } = useApi<Campaign>(`/api/campaigns/${id}`)
  if (error) return <ErrorBox message={error} />
  if (!c) return <Loading />
  return (
    <Card size="sm"><CardHeader>
      <CardTitle className="flex items-center gap-2">{c.name}{c.is_demo && <DemoBadge />}</CardTitle>
      <CardDescription>{c.id} · {c.confidence} confidence · {c.members.length} emails · {fmtDate(c.first_seen)} – {fmtDate(c.last_seen)}</CardDescription>
    </CardHeader>
      <CardContent className="grid gap-4 lg:grid-cols-2">
        <div>
          <div className="mb-2 text-xs uppercase tracking-wide text-muted-foreground">Member emails</div>
          {c.member_details?.map((m) => (
            <Link key={m.id} to={`/investigations/${m.id}?tab=campaign`} className="flex items-center gap-2 rounded px-1 py-1.5 text-sm hover:bg-accent/60">
              <RiskBadge level={m.risk_level} score={m.risk_score} /><span className="truncate">{m.subject || m.id}</span></Link>))}
        </div>
        <div>
          <div className="mb-2 text-xs uppercase tracking-wide text-muted-foreground">Supporting evidence</div>
          {c.shared_indicators.map((e, i) => (
            <div key={i} className="border-b py-1.5 text-xs last:border-0">
              <span className={cn('mr-2 font-medium uppercase', STRENGTH[e.strength])}>{e.strength}</span>{e.detail}
            </div>))}
          {c.is_demo && <p className="mt-2 text-xs text-amber-300">These relationships come from synthetic demo emails.</p>}
        </div>
      </CardContent></Card>
  )
}

export default function Campaigns() {
  const [params, setParams] = useSearchParams()
  const list = useApi<Campaign[]>('/api/campaigns')
  const graph = useApi<{ nodes: GraphEl[]; edges: GraphEl[] }>('/api/graph')
  const selected = params.get('id')
  const linked = useMemo(() => {
    if (!graph.data) return null
    const touched = new Set(graph.data.edges.flatMap((e) => [String(e.data.source), String(e.data.target)]))
    const nodes = graph.data.nodes.filter((n) => n.data.type !== 'email' || touched.has(n.data.id))
    return { nodes, edges: graph.data.edges, hidden: graph.data.nodes.length - nodes.length }
  }, [graph.data])
  if ((list.loading && !list.data) || (graph.loading && !graph.data)) return <Loading label="Building graph" />
  const err = list.error || graph.error
  if (err) return <ErrorBox message={err} />

  return (
    <>
      <PageHeader title="Campaign Graph" subtitle="Emails linked by shared infrastructure, attachments, links and wording. Every connection carries its evidence." />
      {!linked?.edges.length ? (
        <Empty title="No shared indicators yet" icon={<Network className="size-8" />}>Campaigns form automatically when two suspicious emails share one strong indicator (attachment hash, exact URL) or two moderate ones (domain, sending IP, similar text).</Empty>
      ) : (
        <div className="space-y-4">
          <GraphView nodes={linked.nodes} edges={linked.edges} />
          {linked.hidden > 0 && <p className="text-xs text-muted-foreground">{linked.hidden} email(s) share no indicators with any other investigation and are not shown.</p>}
          <div className="flex flex-wrap gap-2">
            {list.data?.length ? list.data.map((c) => (
              <button key={c.id} onClick={() => setParams({ id: c.id })}
                className={cn('rounded-lg border px-3 py-2 text-left text-sm hover:bg-accent/60', selected === c.id && 'border-primary bg-primary/10')}>
                <div className="flex items-center gap-2 font-medium">{c.id}{c.is_demo && <DemoBadge />}</div>
                <div className="text-xs text-muted-foreground">{c.members.length} emails · {c.confidence}</div>
              </button>)) : <p className="text-sm text-muted-foreground">No campaigns yet: no group of suspicious emails shares enough evidence.</p>}
          </div>
          {selected && <CampaignDetail id={selected} />}
        </div>
      )}
    </>
  )
}
