import { useState } from 'react'
import { toast } from 'sonner'
import { CheckCircle2, CircleDashed, FlaskConical, Loader2, RotateCcw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ErrorBox, LinkButton, Loading, PageHeader } from '@/components/common'
import { api, useApi } from '@/lib/api'
import type { Status } from '@/lib/types'

const NAMES: Record<string, string> = {
  ai: 'AI analysis (Claude)', virustotal: 'VirusTotal', abuseipdb: 'AbuseIPDB', geoip: 'Geolocation',
  gmail: 'Gmail integration', outlook: 'Outlook integration', dns: 'DNS verification',
}

export default function SettingsPage() {
  const { data, error, loading } = useApi<Status>('/api/status')
  const [busy, setBusy] = useState<'load' | 'reset' | null>(null)

  async function demo(action: 'load' | 'reset') {
    setBusy(action)
    try {
      const r = await api<{ created?: number; removed: number }>(`/api/demo/${action}`, { method: 'POST' })
      toast.success(action === 'load' ? `Loaded ${r.created} demo emails (replaced ${r.removed})` : `Removed ${r.removed} demo investigations`)
    } catch (e) { toast.error((e as Error).message) } finally { setBusy(null) }
  }

  return (
    <>
      <PageHeader title="Settings" subtitle="Integration status and demo data." />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card><CardHeader><CardTitle>Intelligence providers</CardTitle>
          <CardDescription>Configured on the server in <code>backend/.env</code>. Keys never reach the browser. Unconfigured providers are reported as "not configured", never simulated.</CardDescription></CardHeader>
          <CardContent>
            {loading && <Loading />}{error && <ErrorBox message={error} />}
            {data && Object.entries(data).map(([k, v]) => (
              <div key={k} className="flex items-center justify-between border-b py-2.5 text-sm last:border-0">
                <div><div className="font-medium">{NAMES[k] ?? k}</div><div className="text-xs text-muted-foreground">{v.detail}</div></div>
                {v.configured ? <span className="flex items-center gap-1 text-xs text-risk-safe"><CheckCircle2 className="size-4" />Configured</span>
                  : <span className="flex items-center gap-1 text-xs text-muted-foreground"><CircleDashed className="size-4" />Not configured</span>}
              </div>))}
          </CardContent></Card>
        <div className="space-y-4">
          <Card><CardHeader><CardTitle className="flex items-center gap-2"><FlaskConical className="size-4 text-amber-300" />Demo dataset</CardTitle>
            <CardDescription>Seven synthetic emails (fake CEO payment request, fake invoices, credential phishing, a vendor bank-change scam and a legitimate email). They use reserved <code>.example</code> domains and documentation-range IPs, so live lookups honestly return nothing. They run through the real engine and are labelled as demo everywhere.</CardDescription></CardHeader>
            <CardContent className="flex gap-2">
              <Button onClick={() => demo('load')} disabled={busy !== null}>{busy === 'load' ? <Loader2 className="animate-spin" /> : <FlaskConical />}Load demo data</Button>
              <Button variant="outline" onClick={() => demo('reset')} disabled={busy !== null}>{busy === 'reset' ? <Loader2 className="animate-spin" /> : <RotateCcw />}Reset demo data</Button>
            </CardContent></Card>
          <Card><CardHeader><CardTitle>Mailbox connections</CardTitle>
            <CardDescription>Connect or disconnect Gmail and Outlook (read-only) from the Email Scanner.</CardDescription></CardHeader>
            <CardContent><LinkButton variant="outline" to="/scanner?tab=mailbox">Manage mailboxes</LinkButton></CardContent></Card>
        </div>
      </div>
    </>
  )
}
