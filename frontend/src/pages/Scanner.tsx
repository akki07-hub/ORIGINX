import { useEffect, useRef, useState, type DragEvent } from 'react'
import { useNavigate, useSearchParams } from 'react-router'
import { toast } from 'sonner'
import { FileUp, Info, Loader2, Mail, RefreshCw, Search, Unplug } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Textarea } from '@/components/ui/textarea'
import { ErrorBox, PageHeader } from '@/components/common'
import { api, useApi } from '@/lib/api'
import { fmtBytes, fmtDate } from '@/lib/format'
import type { Summary } from '@/lib/types'

const STEPS = ['Preserving evidence & hashing', 'Verifying SPF / DKIM / DMARC', 'AI content analysis',
  'Origin & reputation lookups', 'Scoring & campaign correlation']

function Progress() {
  const [i, setI] = useState(0)
  useEffect(() => { const t = setInterval(() => setI((x) => Math.min(x + 1, STEPS.length - 1)), 1800); return () => clearInterval(t) }, [])
  return (
    <div className="flex items-center gap-2 text-sm text-muted-foreground" aria-live="polite">
      <Loader2 className="size-4 animate-spin text-primary" />{STEPS[i]}…
    </div>
  )
}

function UploadTab({ onDone }: { onDone: (s: Summary) => void }) {
  const [file, setFile] = useState<File | null>(null)
  const [drag, setDrag] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const input = useRef<HTMLInputElement>(null)

  const pick = (f?: File) => {
    setError(null)
    if (!f) return
    if (!f.name.toLowerCase().endsWith('.eml')) return setError('Only original .eml files are accepted.')
    if (f.size > 10 * 1024 * 1024) return setError('File is larger than 10 MB.')
    setFile(f)
  }
  const onDrop = (e: DragEvent) => { e.preventDefault(); setDrag(false); pick(e.dataTransfer.files[0]) }

  async function submit() {
    if (!file) return
    setBusy(true); setError(null)
    const form = new FormData()
    form.append('file', file)
    try { onDone(await api<Summary>('/api/investigations/upload', { method: 'POST', form })) }
    catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }

  return (
    <div className="space-y-4">
      <div onDragOver={(e) => { e.preventDefault(); setDrag(true) }} onDragLeave={() => setDrag(false)} onDrop={onDrop}
        onClick={() => input.current?.click()} role="button" tabIndex={0}
        onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && input.current?.click()}
        className={`flex cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed px-6 py-12 text-center transition-colors ${drag ? 'border-primary bg-primary/5' : 'hover:border-primary/50'}`}>
        <FileUp className="size-8 text-primary" />
        <div className="font-medium">Drop an .eml file here, or click to browse</div>
        <div className="text-xs text-muted-foreground">Original message with full headers · max 10 MB · attachments are stored inert and never opened</div>
        <input ref={input} type="file" accept=".eml,message/rfc822" hidden onChange={(e) => pick(e.target.files?.[0])} />
      </div>
      {file && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-muted/30 px-4 py-3">
          <div className="text-sm"><span className="font-medium">{file.name}</span> <span className="text-muted-foreground">· {fmtBytes(file.size)}</span></div>
          {busy ? <Progress /> : <Button onClick={submit}>Investigate</Button>}
        </div>
      )}
      {error && <ErrorBox message={error} />}
      <p className="flex gap-2 text-xs text-muted-foreground"><Info className="mt-px size-3.5 shrink-0" />
        In Gmail use ⋮ → “Download message”; in Outlook use File → Save As (.eml). Forwarded copies lose the original headers.</p>
    </div>
  )
}

function PasteTab({ onDone }: { onDone: (s: Summary) => void }) {
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  async function submit() {
    setBusy(true); setError(null)
    try { onDone(await api<Summary>('/api/investigations/paste', { method: 'POST', json: { content: text } })) }
    catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <div className="space-y-3">
      <div className="flex gap-2 rounded-lg border border-risk-medium/30 bg-risk-medium/10 p-3 text-sm text-risk-medium">
        <Info className="mt-0.5 size-4 shrink-0" />
        Pasted body text has no trustworthy headers, so authentication and origin checks cannot run. You get content
        analysis only. Pasting the full raw source (headers included) enables header checks, but DKIM may be unverifiable after copy-paste.
      </div>
      <Textarea value={text} onChange={(e) => setText(e.target.value)} rows={12} className="font-mono text-xs"
        placeholder="Paste the email body, or the full raw message source…" maxLength={2_000_000} />
      {error && <ErrorBox message={error} />}
      <div className="flex justify-end">{busy ? <Progress /> : <Button disabled={!text.trim()} onClick={submit}>Analyse content</Button>}</div>
    </div>
  )
}

type Conn = { provider: 'gmail' | 'outlook'; label: string; configured: boolean; connected: boolean; account?: string; connected_at?: string }
type Msg = { id: string; from: string; subject: string; date: string; snippet: string }

function MailboxPanel({ conn, onChange, onDone }: { conn: Conn; onChange: () => void; onDone: (s: Summary) => void }) {
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const msgs = useApi<Msg[]>(conn.connected ? `/api/integrations/${conn.provider}/messages?q=${encodeURIComponent(query)}` : null)
  const [busyId, setBusyId] = useState<string | null>(null)

  async function connect() {
    try { window.location.href = (await api<{ auth_url: string }>(`/api/integrations/${conn.provider}/connect`)).auth_url }
    catch (e) { toast.error((e as Error).message) }
  }
  async function disconnect() {
    await api(`/api/integrations/${conn.provider}`, { method: 'DELETE' })
    toast.success(`${conn.label} disconnected and tokens deleted`)
    onChange()
  }
  async function analyse(id: string) {
    setBusyId(id)
    try { onDone(await api<Summary>(`/api/integrations/${conn.provider}/messages/${encodeURIComponent(id)}/analyze`, { method: 'POST' })) }
    catch (e) { toast.error((e as Error).message) } finally { setBusyId(null) }
  }

  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Mail className="size-4" />{conn.label}</CardTitle>
        <CardDescription>
          {!conn.configured ? 'Not configured on the server. Add OAuth client credentials to backend/.env (see README).'
            : conn.connected ? `Connected as ${conn.account} · read-only access since ${fmtDate(conn.connected_at)}`
              : 'Read-only OAuth access. ORIGINX never sends, moves, deletes or modifies mail.'}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {!conn.connected ? (
          <Button disabled={!conn.configured} onClick={connect}>Connect {conn.label}</Button>
        ) : (
          <>
            <div className="flex gap-2">
              <form className="flex flex-1 gap-2" onSubmit={(e) => { e.preventDefault(); setQuery(q) }}>
                <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search mailbox (e.g. invoice)" />
                <Button type="submit" variant="outline"><Search />Search</Button>
              </form>
              <Button variant="ghost" size="icon" onClick={msgs.reload} aria-label="Refresh"><RefreshCw /></Button>
              <Button variant="ghost" onClick={disconnect}><Unplug />Disconnect</Button>
            </div>
            {msgs.error && <ErrorBox message={msgs.error} />}
            {msgs.loading && <div className="text-sm text-muted-foreground">Loading messages…</div>}
            <div className="divide-y rounded-lg border">
              {msgs.data?.map((m) => (
                <div key={m.id} className="flex items-center gap-3 px-3 py-2">
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm">{m.subject || '(no subject)'}</div>
                    <div className="truncate text-xs text-muted-foreground">{m.from} · {m.date}</div>
                  </div>
                  <Button size="sm" variant="outline" disabled={busyId !== null} onClick={() => analyse(m.id)}>
                    {busyId === m.id ? <Loader2 className="animate-spin" /> : null}Analyse
                  </Button>
                </div>
              ))}
              {msgs.data?.length === 0 && <div className="p-4 text-center text-sm text-muted-foreground">No messages found.</div>}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  )
}

export default function Scanner() {
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const conns = useApi<Conn[]>('/api/integrations')
  const done = (s: Summary) => {
    if (s.status === 'failed') toast.error('Analysis failed; the original evidence was preserved.')
    else toast.success(`Investigation ${s.id} complete: ${s.risk_level} (${s.risk_score}/100)`)
    navigate(`/investigations/${s.id}`)
  }
  useEffect(() => {
    const c = params.get('connected'); const e = params.get('mailbox_error')
    if (c) toast.success(`${c === 'gmail' ? 'Gmail' : 'Outlook'} connected (read-only)`)
    if (e) toast.error(`Mailbox connection failed: ${e}`)
  }, [params])

  return (
    <>
      <PageHeader title="Email Scanner" subtitle="Every submission runs the same investigation engine." />
      <Tabs defaultValue={params.get('connected') || params.get('mailbox_error') || params.get('tab') === 'mailbox' ? 'mailbox' : 'upload'}>
        <TabsList>
          <TabsTrigger value="upload">Upload .eml</TabsTrigger>
          <TabsTrigger value="paste">Paste content</TabsTrigger>
          <TabsTrigger value="mailbox">Gmail / Outlook</TabsTrigger>
        </TabsList>
        <Card className="mt-2"><CardContent>
          <TabsContent value="upload"><UploadTab onDone={done} /></TabsContent>
          <TabsContent value="paste"><PasteTab onDone={done} /></TabsContent>
          <TabsContent value="mailbox">
            {conns.error && <ErrorBox message={conns.error} />}
            <div className="grid gap-4 lg:grid-cols-2">
              {conns.data?.map((c) => <MailboxPanel key={c.provider} conn={c} onChange={conns.reload} onDone={done} />)}
            </div>
          </TabsContent>
        </CardContent></Card>
      </Tabs>
    </>
  )
}
