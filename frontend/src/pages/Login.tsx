import { useState, type FormEvent } from 'react'
import { Navigate, useNavigate } from 'react-router'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { ErrorBox, Logo } from '@/components/common'
import { TraceScene } from '@/components/Motion'
import { useAuth } from '@/lib/auth'

export default function Login() {
  const { user, login, register } = useAuth()
  const navigate = useNavigate()
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (user) return <Navigate to="/" replace />

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      if (mode === 'login') await login(email, password)
      else await register(name, email, password)
      navigate('/')
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid min-h-svh lg:grid-cols-[1.1fr_1fr]">
      <div className="relative hidden overflow-hidden border-r bg-sidebar p-12 lg:flex lg:flex-col lg:justify-between">
        <div className="pointer-events-none absolute inset-0 opacity-[0.07] [background-image:linear-gradient(var(--primary)_1px,transparent_1px),linear-gradient(90deg,var(--primary)_1px,transparent_1px)] [background-size:44px_44px]" />
        <Logo size="lg" />
        <TraceScene className="relative mx-auto max-w-lg" />
        <div className="relative max-w-md space-y-5">
          <h2 className="text-3xl font-semibold leading-tight tracking-tight">Every email leaves a trail.<br /><span className="text-primary">ORIGINX follows it.</span></h2>
          <ul className="space-y-2.5 text-sm text-muted-foreground">
            <li>Independent SPF, DKIM and DMARC verification. Not copied from headers.</li>
            <li>Origin tracing through the Received chain, with trust levels for every hop.</li>
            <li>Campaign correlation backed by evidence you can inspect.</li>
            <li>Tamper-evident evidence and forensic PDF reports.</li>
          </ul>
        </div>
        <p className="relative text-xs text-muted-foreground">Email content is treated as untrusted data at every step.</p>
      </div>
      <div className="flex items-center justify-center p-6">
        <form onSubmit={submit} className="w-full max-w-sm space-y-5">
          <div className="lg:hidden"><Logo /></div>
          <div>
            <h1 className="text-xl font-semibold">{mode === 'login' ? 'Sign in to your workspace' : 'Create an analyst account'}</h1>
            <p className="mt-1 text-sm text-muted-foreground">Investigations are private to your account.</p>
          </div>
          {error && <ErrorBox message={error} />}
          {mode === 'register' && (
            <div className="space-y-1.5"><Label htmlFor="name">Name</Label>
              <Input id="name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} autoComplete="name" /></div>
          )}
          <div className="space-y-1.5"><Label htmlFor="email">Email</Label>
            <Input id="email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" /></div>
          <div className="space-y-1.5"><Label htmlFor="password">Password</Label>
            <Input id="password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required
              minLength={mode === 'register' ? 10 : 1} autoComplete={mode === 'login' ? 'current-password' : 'new-password'} />
            {mode === 'register' && <p className="text-xs text-muted-foreground">At least 10 characters.</p>}
          </div>
          <Button type="submit" className="h-9 w-full" disabled={busy}>
            {busy && <Loader2 className="animate-spin" />}{mode === 'login' ? 'Sign in' : 'Create account'}
          </Button>
          <button type="button" className="w-full text-center text-sm text-muted-foreground hover:text-foreground"
            onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setError(null) }}>
            {mode === 'login' ? 'New here? Create an account' : 'Already have an account? Sign in'}
          </button>
        </form>
      </div>
    </div>
  )
}
