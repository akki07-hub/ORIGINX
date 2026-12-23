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

// The server runs every check in one request, so say what is running rather than fake a step-by-step timer.
function Progress() {
  return (
    <div role="status" aria-live="polite" className="flex items-start gap-3 text-sm">
      <Loader2 className="mt-0.5 size-4 shrink-0 animate-spin text-primary" />
      <div>
        <div className="font-bold">Investigating</div>
        <div className="text-muted-foreground">Checking the sender, tracing the servers, scanning links and attachments, and scoring the risk. This usually takes under a minute.</div>
      </div>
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
        className={`flex cursor-pointer flex-col items-center justify-center gap-2 rounded-md border-2 border-dashed px-6 py-12 text-center transition-colors ${drag ? 'border-primary bg-primary/5' : 'hover:border-primary/50'}`}>
        <FileUp className="size-8 text-primary" />
        <div className="font-medium">Drop an .eml file here, or click to browse</div>
        <div className="text-xs text-muted-foreground">Original message with full headers, up to 10 MB. Attachments are stored inert and never opened</div>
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
      <p className="flex gap-2 text-xs text-muted-foreground">
        <Info className="mt-px size-3.5 shrink-0" />
        Pasting body text gives content analysis only. For sender authentication and origin tracing, upload the
        original .eml, or paste the full raw source including headers.
      </p>
      {/* the UI kit's textarea auto-sizes to content (ignores rows), so give it a real working height */}
      <Textarea value={text} onChange={(e) => setText(e.target.value)} className="min-h-72 max-h-[60vh] font-mono text-xs"
        placeholder="Paste the email body, or the full raw message source…" maxLength={2_000_000} />
      {error && <ErrorBox message={error} />}
      <div className="flex justify-end">{busy ? <Progress /> : <Button disabled={!text.trim()} onClick={submit}>Analyse content</Button>}</div>
    </div>
  )
}

type Conn = { provider: 'gmail'; label: string; configured: boolean; connected: boolean; account?: string; connected_at?: string }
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
            : conn.connected ? `Connected as ${conn.account}, read-only, since ${fmtDate(conn.connected_at)}`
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
                    <div className="flex gap-3 truncate text-xs text-muted-foreground"><span className="truncate">{m.from}</span><span className="shrink-0">{m.date}</span></div>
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
    if (c) toast.success('Gmail connected (read-only)')
    if (e) toast.error(`Mailbox connection failed: ${e}`)
  }, [params])

  return (
    <>
      <PageHeader title="Email Scanner" subtitle="Every submission runs the same investigation engine." />
      <Tabs defaultValue={params.get('connected') || params.get('mailbox_error') || params.get('tab') === 'mailbox' ? 'mailbox' : 'upload'}>
        <TabsList>
          <TabsTrigger value="upload">Upload .eml</TabsTrigger>
          <TabsTrigger value="paste">Paste content</TabsTrigger>
          <TabsTrigger value="mailbox">Gmail</TabsTrigger>
        </TabsList>
        <Card className="mt-2"><CardContent>
          <TabsContent value="upload"><UploadTab onDone={done} /></TabsContent>
          <TabsContent value="paste"><PasteTab onDone={done} /></TabsContent>
          <TabsContent value="mailbox">
            {conns.error && <ErrorBox message={conns.error} />}
            <div className="grid max-w-2xl gap-4">
              {conns.data?.map((c) => <MailboxPanel key={c.provider} conn={c} onChange={conns.reload} onDone={done} />)}
            </div>
          </TabsContent>
        </CardContent></Card>
      </Tabs>
    </>
  )
}
