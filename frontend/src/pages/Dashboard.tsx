import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { ScanLine, ShieldAlert } from 'lucide-react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Empty, ErrorBox, LinkButton, Loading, PageHeader } from '@/components/common'
import Inbox from '@/components/Inbox'
import { useApi } from '@/lib/api'
import { RISK_HEX } from '@/lib/format'
import type { RiskLevel } from '@/lib/types'

type Dash = {
  totals: Record<'analysed' | 'safe' | 'suspicious' | 'high_risk' | 'phishing' | 'bec' | 'campaigns' | 'failed', number>
  distribution: { level: RiskLevel; count: number }[]
  categories: { category: string; count: number }[]
  activity: { date: string; total: number; threats: number }[]
}
// Validated (dataviz validate_palette.js, light surface): total = navy, threats = orange.
const SERIES = { total: '#1f5f99', threats: '#d9622b' }
const AXIS = { stroke: 'var(--muted-foreground)', fontSize: 12, tickLine: false, axisLine: false }
const TIP = { contentStyle: { background: 'var(--popover)', border: '1px solid var(--border)', borderRadius: 4, fontSize: 13 },
  labelStyle: { color: 'var(--foreground)' }, itemStyle: { color: 'var(--foreground)' }, cursor: { fill: 'rgb(0 0 0 / 4%)' } }

// One ruled strip of counts: a table of figures, not a wall of icon cards.
function Totals({ t }: { t: Dash['totals'] }) {
  const cells: [string, number][] = [['Analysed', t.analysed], ['Safe', t.safe], ['Suspicious', t.suspicious], ['High risk', t.high_risk],
    ['Phishing', t.phishing], ['BEC fraud', t.bec], ['Campaigns', t.campaigns], ['Failed', t.failed]]
  return (
    <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border sm:grid-cols-4 xl:grid-cols-8">
      {cells.map(([label, value]) => (
        <div key={label} className="bg-background px-4 py-3">
          <dt className="text-xs text-muted-foreground">{label}</dt>
          <dd className="mt-0.5 text-2xl font-bold tabular-nums">{value}</dd>
        </div>))}
    </dl>
  )
}

export default function Dashboard() {
  const { data, error, loading } = useApi<Dash>('/api/dashboard')
  if (loading && !data) return <Loading label="Loading dashboard" />
  if (error) return <ErrorBox message={error} />
  if (!data) return null
  const t = data.totals

  return (
    <>
      <PageHeader title="Dashboard" subtitle="Every email you have investigated, with its risk."
        actions={<>
          {t.campaigns > 0 && <LinkButton to="/campaigns" variant="outline">View campaigns</LinkButton>}
          <LinkButton to="/scanner"><ScanLine />Investigate an email</LinkButton>
        </>} />
      {t.analysed === 0 ? (
        <Empty title="No investigations yet" icon={<ShieldAlert className="size-8" />}>
          Upload an original <code>.eml</code> file in the Email Scanner, or add the sample emails from Settings
          to see campaign correlation in action.
          <div className="mt-4 flex justify-center gap-2">
            <LinkButton to="/scanner">Open scanner</LinkButton>
            <LinkButton variant="outline" to="/settings">Try sample emails</LinkButton>
          </div>
        </Empty>
      ) : (
        <div className="space-y-6">
          <Totals t={t} />
          <Inbox counts={{ all: t.analysed,
            threats: data.distribution.filter((d) => ['Medium', 'High', 'Critical'].includes(d.level)).reduce((n, d) => n + d.count, 0),
            safe: data.distribution.find((d) => d.level === 'Safe')?.count ?? 0 }} />
          <div className="grid gap-4 lg:grid-cols-5">
            <Card className="lg:col-span-3">
              <CardHeader><CardTitle>Analysis activity, last 14 days</CardTitle></CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer>
                  <AreaChart data={data.activity} margin={{ left: -20, right: 8, top: 4 }}>
                    <CartesianGrid vertical={false} stroke="var(--border)" />
                    <XAxis dataKey="date" {...AXIS} tickFormatter={(d: string) => d.slice(5)} minTickGap={20} />
                    <YAxis allowDecimals={false} {...AXIS} />
                    <Tooltip {...TIP} cursor={{ stroke: 'var(--muted-foreground)', strokeDasharray: 3 }} />
                    <Legend iconType="plainline" wrapperStyle={{ fontSize: 12 }} />
                    <Area name="All emails" dataKey="total" type="monotone" stroke={SERIES.total} strokeWidth={2} fill={SERIES.total} fillOpacity={0.08} activeDot={{ r: 4 }} />
                    <Area name="Medium+ threats" dataKey="threats" type="monotone" stroke={SERIES.threats} strokeWidth={2} fill={SERIES.threats} fillOpacity={0.08} activeDot={{ r: 4 }} />
                  </AreaChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
            <Card className="lg:col-span-2">
              <CardHeader><CardTitle>Threat distribution</CardTitle></CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer>
                  <BarChart data={data.distribution} margin={{ left: -20, right: 8, top: 4 }} barCategoryGap="28%">
                    <CartesianGrid vertical={false} stroke="var(--border)" />
                    <XAxis dataKey="level" {...AXIS} />
                    <YAxis allowDecimals={false} {...AXIS} />
                    <Tooltip {...TIP} />
                    <Bar dataKey="count" name="Emails" radius={[3, 3, 0, 0]}>
                      {data.distribution.map((d) => <Cell key={d.level} fill={RISK_HEX[d.level]} />)}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
          </div>

          {data.categories.length > 0 && (
            <Card>
              <CardHeader><CardTitle>Threat categories (non-safe emails)</CardTitle></CardHeader>
              <CardContent className="flex flex-wrap gap-2">
                {data.categories.map((c) => (
                  <span key={c.category} className="rounded-md border px-2.5 py-1 text-sm">{c.category} <span className="ml-1 font-mono text-muted-foreground">{c.count}</span></span>
                ))}
              </CardContent>
            </Card>
          )}
        </div>
      )}
    </>
  )
}
