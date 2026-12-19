import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { api } from './api'

export type User = { id: string; email: string; name: string }
type Ctx = {
  user: User | null; ready: boolean
  login: (email: string, password: string) => Promise<void>
  register: (name: string, email: string, password: string) => Promise<void>
  logout: () => Promise<void>
  setUser: (u: User) => void
}
const AuthCtx = createContext<Ctx | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [ready, setReady] = useState(false)

  useEffect(() => {
    api<User>('/api/auth/me').then(setUser).catch(() => setUser(null)).finally(() => setReady(true))
    const onUnauthorized = () => setUser(null)
    window.addEventListener('originx:unauthorized', onUnauthorized)
    return () => window.removeEventListener('originx:unauthorized', onUnauthorized)
  }, [])

  const login = useCallback(async (email: string, password: string) => {
    setUser(await api<User>('/api/auth/login', { method: 'POST', json: { email, password } }))
  }, [])
  const register = useCallback(async (name: string, email: string, password: string) => {
    setUser(await api<User>('/api/auth/register', { method: 'POST', json: { name, email, password } }))
  }, [])
  const logout = useCallback(async () => {
    await api('/api/auth/logout', { method: 'POST' }).catch(() => undefined)
    setUser(null)
  }, [])

  return <AuthCtx.Provider value={{ user, ready, login, register, logout, setUser }}>{children}</AuthCtx.Provider>
}

export function useAuth() {
  const ctx = useContext(AuthCtx)
  if (!ctx) throw new Error('useAuth outside AuthProvider')
  return ctx
}
