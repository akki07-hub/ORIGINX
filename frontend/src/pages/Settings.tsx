import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { CheckCircle2, CircleDashed, FlaskConical, Loader2, Mail, RotateCcw, Unplug } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { ErrorBox, Loading, PageHeader } from '@/components/common'
import { api, useApi } from '@/lib/api'
import { useAuth, type User } from '@/lib/auth'
import { fmtDate } from '@/lib/format'
import type { Status } from '@/lib/types'

// What each check does for the person reading the results, not which service powers it.
const CHECKS: { key: string; name: string; does: string }[] = [
  { key: 'dns', name: 'Sender verification', does: 'Confirms the email really comes from the domain it claims (SPF, DKIM and DMARC).' },
  { key: 'ai', name: 'AI scam detection', does: 'Reads the wording for phishing, fake invoices, CEO fraud and pressure tactics.' },
  { key: 'virustotal', name: 'Link and website reputation', does: 'Asks VirusTotal whether over 90 security engines flag the links and domains.' },
  { key: 'abuseipdb', name: 'Sending server reputation', does: 'Checks whether the server that sent the email has been reported for spam or attacks.' },
  { key: 'geoip', name: 'Location map', does: 'Shows where the sending server is on a map.' },
]

function Account() {
  const { user, setUser } = useAuth()
  const [name, setName] = useState(user?.name ?? '')
  const [pw, setPw] = useState({ current: '', next: '', confirm: '' })
  const [busy, setBusy] = useState<'name' | 'pw' | null>(null)
  const [pwError, setPwError] = useState<string | null>(null)

  async function saveName(e: FormEvent) {
    e.preventDefault()
    setBusy('name')
    try { setUser(await api<User>('/api/auth/me', { method: 'PATCH', json: { name } })); toast.success('Name saved') }
    catch (err) { toast.error((err as Error).message) } finally { setBusy(null) }
  }
  async function changePassword(e: FormEvent) {
    e.preventDefault()
    setPwError(null)
    if (pw.next !== pw.confirm) return setPwError("The new passwords don't match.")
    setBusy('pw')
    try {
      const r = await api<{ other_sessions_ended: number }>('/api/auth/password', { method: 'POST',
        json: { current_password: pw.current, new_password: pw.next } })
      setPw({ current: '', next: '', confirm: '' })
      toast.success(r.other_sessions_ended ? `Password changed. Signed out ${r.other_sessions_ended} other device${r.other_sessions_ended > 1 ? 's' : ''}.` : 'Password changed')
    } catch (err) { setPwError((err as Error).message) } finally { setBusy(null) }
  }

  return (
    <Card><CardHeader><CardTitle>Your account</CardTitle>
      <CardDescription>Your investigations are private: nobody else using ORIGINX can see them.</CardDescription></CardHeader>
      <CardContent className="space-y-6">
        <form onSubmit={saveName} className="space-y-3">
          <div className="space-y-1.5"><Label htmlFor="acct-email">Email</Label>
            <Input id="acct-email" value={user?.email ?? ''} disabled /></div>
          <div className="space-y-1.5"><Label htmlFor="acct-name">Name</Label>
            <div className="flex gap-2">
              <Input id="acct-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} required />
              <Button type="submit" variant="outline" disabled={busy !== null || !name.trim() || name.trim() === user?.name}>
                {busy === 'name' && <Loader2 className="animate-spin" />}Save name</Button>
            </div></div>
        </form>
        <form onSubmit={changePassword} className="space-y-3 border-t pt-5">
          <div className="text-sm font-medium">Change password</div>
          <div className="space-y-1.5"><Label htmlFor="pw-current">Current password</Label>
            <Input id="pw-current" type="password" autoComplete="current-password" value={pw.current} required
              onChange={(e) => setPw({ ...pw, current: e.target.value })} /></div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5"><Label htmlFor="pw-new">New password</Label>
              <Input id="pw-new" type="password" autoComplete="new-password" minLength={10} value={pw.next} required
                onChange={(e) => setPw({ ...pw, next: e.target.value })} /></div>
            <div className="space-y-1.5"><Label htmlFor="pw-confirm">Repeat new password</Label>
              <Input id="pw-confirm" type="password" autoComplete="new-password" minLength={10} value={pw.confirm} required
                onChange={(e) => setPw({ ...pw, confirm: e.target.value })} /></div>
          </div>
          <p className="text-xs text-muted-foreground">At least 10 characters. Changing it signs you out on your other devices.</p>
          {pwError && <ErrorBox message={pwError} />}
          <Button type="submit" disabled={busy !== null}>{busy === 'pw' && <Loader2 className="animate-spin" />}Change password</Button>
        </form>
      </CardContent></Card>
  )
}

type Conn = { provider: string; label: string; configured: boolean; connected: boolean; account?: string; connected_at?: string }

function GmailCard() {
  const { data, error, reload } = useApi<Conn[]>('/api/integrations')
  const [busy, setBusy] = useState(false)
  const g = data?.find((c) => c.provider === 'gmail')
  async function connect() {
    setBusy(true)
    try { window.location.href = (await api<{ auth_url: string }>('/api/integrations/gmail/connect')).auth_url }
    catch (e) { toast.error((e as Error).message); setBusy(false) }
  }
  async function disconnect() {
    setBusy(true)
    try { await api('/api/integrations/gmail', { method: 'DELETE' }); toast.success('Gmail disconnected. Access removed.'); reload() }
    catch (e) { toast.error((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <Card><CardHeader><CardTitle className="flex items-center gap-2"><Mail className="size-4" />Gmail</CardTitle>
      <CardDescription>Pick emails straight from your inbox to investigate. ORIGINX can only read. It never sends, deletes or changes your mail.</CardDescription></CardHeader>
      <CardContent>
        {error && <ErrorBox message={error} />}
        {!g ? <Loading /> : !g.configured ? (
          <p className="text-sm text-muted-foreground">Gmail import isn't set up on this server yet. You can still upload emails as .eml files.</p>
        ) : g.connected ? (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-sm"><span className="font-medium">{g.account}</span>
              <div className="text-xs text-muted-foreground">Connected {fmtDate(g.connected_at)}</div></div>
            <Button variant="outline" onClick={disconnect} disabled={busy}>{busy ? <Loader2 className="animate-spin" /> : <Unplug />}Disconnect Gmail</Button>
          </div>
        ) : <Button onClick={connect} disabled={busy}>{busy ? <Loader2 className="animate-spin" /> : <Mail />}Connect Gmail</Button>}
      </CardContent></Card>
  )
}

function Checks() {
  const { data, error, loading } = useApi<Status>('/api/status')
  return (
    <Card><CardHeader><CardTitle>What ORIGINX checks</CardTitle>
      <CardDescription>Every email you investigate goes through these checks. Anything switched off is shown as "not checked" in results, never guessed.</CardDescription></CardHeader>
      <CardContent>
        {loading && <Loading />}{error && <ErrorBox message={error} />}
        {data && CHECKS.map((c) => {
          const on = data[c.key]?.configured
          return (
            <div key={c.key} className="flex items-start justify-between gap-4 border-b py-3 last:border-0">
              <div><div className="text-sm font-medium">{c.name}</div><div className="text-xs text-muted-foreground">{c.does}</div></div>
              {on ? <span className="flex shrink-0 items-center gap-1 text-xs text-risk-safe"><CheckCircle2 className="size-4" />On</span>
                : <span className="flex shrink-0 items-center gap-1 text-xs text-muted-foreground"><CircleDashed className="size-4" />Not set up</span>}
            </div>)
        })}
      </CardContent></Card>
  )
}

function SampleEmails() {
  const [busy, setBusy] = useState<'load' | 'reset' | null>(null)
  async function run(action: 'load' | 'reset') {
    setBusy(action)
    try {
      const r = await api<{ created?: number; removed: number }>(`/api/demo/${action}`, { method: 'POST' })
      toast.success(action === 'load' ? `Added ${r.created} sample emails` : `Removed ${r.removed} sample emails`)
    } catch (e) { toast.error((e as Error).message) } finally { setBusy(null) }
  }
  return (
    <Card><CardHeader><CardTitle className="flex items-center gap-2"><FlaskConical className="size-4 text-amber-300" />Sample emails</CardTitle>
      <CardDescription>Try ORIGINX without your own mail: 7 made-up emails, including a fake CEO payment request, fake invoices,
        login scams and one genuine email. They're marked Demo everywhere and never mix with your real investigations.</CardDescription></CardHeader>
      <CardContent className="flex flex-wrap gap-2">
        <Button onClick={() => run('load')} disabled={busy !== null}>{busy === 'load' ? <Loader2 className="animate-spin" /> : <FlaskConical />}Add sample emails</Button>
        <Button variant="outline" onClick={() => run('reset')} disabled={busy !== null}>{busy === 'reset' ? <Loader2 className="animate-spin" /> : <RotateCcw />}Remove sample emails</Button>
      </CardContent></Card>
  )
}

function Privacy() {
  return (
    <Card><CardHeader><CardTitle>Your data</CardTitle></CardHeader>
      <CardContent>
        <ul className="list-disc space-y-1.5 pl-5 text-sm text-muted-foreground">
          <li>Each email you submit is kept exactly as received, so you can prove later that it wasn't changed.</li>
          <li>Links inside emails are never opened, and attachments are never run.</li>
          <li>Every action, such as uploads, checks and reports, is recorded in a tamper-proof activity log.</li>
          <li>Gmail access is read-only, and disconnecting deletes ORIGINX's access straight away.</li>
        </ul>
      </CardContent></Card>
  )
}

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" subtitle="Your account, connected mailbox and what ORIGINX checks for you." />
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <div className="space-y-4"><Account /><Privacy /></div>
        <div className="space-y-4"><GmailCard /><Checks /><SampleEmails /></div>
      </div>
    </>
  )
}
