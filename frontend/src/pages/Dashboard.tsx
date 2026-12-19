import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { AlertOctagon, Briefcase, Fish, MailCheck, MailWarning, Network, ScanLine, ShieldAlert } from 'lucide-react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Reveal, TraceScene } from '@/components/Motion'
import { Empty, ErrorBox, LinkButton, Loading } from '@/components/common'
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
// Validated (dataviz validate_palette.js, dark surface): total = cyan, threats = orange.
const SERIES = { total: '#0ea5c4', threats: '#e8692a' }
const AXIS = { stroke: 'var(--muted-foreground)', fontSize: 11, tickLine: false, axisLine: false }
const TIP = { contentStyle: { background: 'var(--popover)', border: '1px solid var(--border)', borderRadius: 8, fontSize: 12 },
  labelStyle: { color: 'var(--foreground)' }, itemStyle: { color: 'var(--foreground)' }, cursor: { fill: 'oklch(1 0 0 / 4%)' } }

function Stat({ label, value, icon: Icon, tone }: { label: string; value: number; icon: typeof ScanLine; tone?: string }) {
  return (
    <Card size="sm" className="gap-1">
      <CardContent className="flex items-start justify-between">
        <div>
          <div className="text-xs text-muted-foreground">{label}</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">{value}</div>
        </div>
        <Icon className={`size-4 ${tone ?? 'text-muted-foreground'}`} />
      </CardContent>
    </Card>
  )
}

function Hero({ analysed, highRisk, campaigns }: { analysed: number; highRisk: number; campaigns: number }) {
  return (
    <section className="relative mb-8 overflow-hidden rounded-2xl border border-ion/15 bg-gradient-to-br from-[#0d1430]/90 via-[#0a0f24]/80 to-[#120b2e]/90 p-6 md:p-8">
      <div className="grid items-center gap-6 lg:grid-cols-[1fr_1.1fr]">
        <div className="max-w-xl">
          <h1 className="ox-sheen text-3xl font-semibold leading-tight md:text-[2.6rem]">Every email leaves a trail.</h1>
          <p className="mt-3 text-[15px] leading-relaxed text-muted-foreground">
            ORIGINX checks who really sent a message, follows it back through every server it passed, and links it to
            the campaigns it belongs to.
          </p>
          <p className="mt-4 text-sm text-foreground/90">
            {analysed === 0 ? 'Nothing investigated yet. Start with one email, or try the sample emails.'
              : `You've investigated ${analysed} email${analysed === 1 ? '' : 's'}: ${highRisk} high-risk, across ${campaigns} campaign${campaigns === 1 ? '' : 's'}.`}
          </p>
          <div className="mt-5 flex flex-wrap gap-2">
            <LinkButton to="/scanner" size="lg" className="shadow-[0_0_24px_-6px_var(--ion)]"><ScanLine />Investigate an email</LinkButton>
            <LinkButton to={analysed ? '/campaigns' : '/settings'} variant="outline" size="lg">{analysed ? 'Open campaign graph' : 'Try sample emails'}</LinkButton>
          </div>
        </div>
        <TraceScene className="max-h-72" />
      </div>
    </section>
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
      <Hero analysed={t.analysed} highRisk={t.high_risk} campaigns={t.campaigns} />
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
          <Inbox counts={{ all: t.analysed,
            threats: data.distribution.filter((d) => ['Medium', 'High', 'Critical'].includes(d.level)).reduce((n, d) => n + d.count, 0),
            safe: data.distribution.find((d) => d.level === 'Safe')?.count ?? 0 }} />
          <Reveal className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-8">
            <Stat label="Emails analysed" value={t.analysed} icon={ScanLine} />
            <Stat label="Safe" value={t.safe} icon={MailCheck} tone="text-risk-safe" />
            <Stat label="Suspicious" value={t.suspicious} icon={MailWarning} tone="text-risk-medium" />
            <Stat label="High risk" value={t.high_risk} icon={AlertOctagon} tone="text-risk-critical" />
            <Stat label="Phishing" value={t.phishing} icon={Fish} />
            <Stat label="BEC" value={t.bec} icon={Briefcase} />
            <Stat label="Campaigns" value={t.campaigns} icon={Network} tone="text-primary" />
            <Stat label="Failed analyses" value={t.failed} icon={AlertOctagon} />
          </Reveal>

          <Reveal className="grid gap-4 lg:grid-cols-5">
            <Card className="lg:col-span-3">
              <CardHeader><CardTitle>Analysis activity · last 14 days</CardTitle></CardHeader>
              <CardContent className="h-64">
                <ResponsiveContainer>
                  <AreaChart data={data.activity} margin={{ left: -20, right: 8, top: 4 }}>
                    <CartesianGrid vertical={false} stroke="var(--border)" />
                    <XAxis dataKey="date" {...AXIS} tickFormatter={(d: string) => d.slice(5)} minTickGap={20} />
                    <YAxis allowDecimals={false} {...AXIS} />
                    <Tooltip {...TIP} cursor={{ stroke: 'var(--muted-foreground)', strokeDasharray: 3 }} />
                    <Legend iconType="plainline" wrapperStyle={{ fontSize: 12 }} />
                    <Area name="All emails" dataKey="total" type="monotone" stroke={SERIES.total} strokeWidth={2} fill={SERIES.total} fillOpacity={0.12} activeDot={{ r: 4 }} />
                    <Area name="Medium+ threats" dataKey="threats" type="monotone" stroke={SERIES.threats} strokeWidth={2} fill={SERIES.threats} fillOpacity={0.12} activeDot={{ r: 4 }} />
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
                    <Bar dataKey="count" name="Emails" radius={[4, 4, 0, 0]}>
                      {data.distribution.map((d) => <Cell key={d.level} fill={RISK_HEX[d.level]} />)}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
          </Reveal>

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
