import { Link } from 'react-router'
import { Network } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { DemoBadge, Empty, ErrorBox, Loading, PageHeader, RiskBadge } from '@/components/common'
import { useApi } from '@/lib/api'
import { fmtDate } from '@/lib/format'
import type { Campaign } from '@/lib/types'
import { cn } from '@/lib/utils'

const STRENGTH = { strong: 'border-risk-critical/40 text-risk-critical', moderate: 'border-risk-medium/40 text-risk-medium',
  weak: 'border-border text-muted-foreground' }

function CampaignCard({ id }: { id: string }) {
  const { data: c, error } = useApi<Campaign>(`/api/campaigns/${id}`)
  if (error) return <ErrorBox message={error} />
  if (!c) return <Loading />
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">{c.name}{c.is_demo && <DemoBadge />}</CardTitle>
        <CardDescription>{c.members.length} related emails, {c.confidence.toLowerCase()} confidence. First seen {fmtDate(c.first_seen)}, last seen {fmtDate(c.last_seen)}.</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-5 lg:grid-cols-2">
        <div>
          <div className="mb-2 text-sm font-medium">Emails in this campaign</div>
          <div className="divide-y rounded-lg border">{c.member_details?.map((m) => (
            <Link key={m.id} to={`/investigations/${m.id}?tab=campaign`} className="flex items-center gap-3 px-3 py-2 text-sm hover:bg-accent/60">
              <RiskBadge level={m.risk_level} score={m.risk_score} />
              <span className="min-w-0 flex-1 truncate">{m.subject || '(no subject)'}</span>
              <span className="hidden truncate text-xs text-muted-foreground sm:block">{m.from?.address}</span>
            </Link>))}</div>
        </div>
        <div>
          <div className="mb-2 text-sm font-medium">What they have in common</div>
          <ul className="space-y-1.5">{c.shared_indicators.map((e, i) => (
            <li key={i} className="flex items-start gap-2 text-sm">
              <span className={cn('mt-px w-[4.5rem] shrink-0 rounded border px-1 text-center text-[10px] uppercase', STRENGTH[e.strength])}>{e.strength}</span>
              <span className="min-w-0 break-words text-muted-foreground">{e.detail}</span>
            </li>))}</ul>
          {c.is_demo && <p className="mt-3 text-xs text-amber-300">These links come from synthetic demo emails.</p>}
        </div>
      </CardContent>
    </Card>
  )
}

export default function Campaigns() {
  const { data, error, loading } = useApi<Campaign[]>('/api/campaigns')
  if (loading && !data) return <Loading label="Loading campaigns" />
  if (error) return <ErrorBox message={error} />
  return (
    <>
      <PageHeader title="Campaigns" subtitle="Groups of suspicious emails that share the same attachments, links, servers or wording, so they likely come from the same attacker." />
      {!data?.length ? (
        <Empty title="No campaigns yet" icon={<Network className="size-8" />}>
          A campaign forms when two suspicious emails share one strong match (the same attachment or exact link) or two
          moderate ones (the same domain, sending server or wording).
        </Empty>
      ) : <div className="space-y-4">{data.map((c) => <CampaignCard key={c.id} id={c.id} />)}</div>}
    </>
  )
}
