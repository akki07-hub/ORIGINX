import type { RiskLevel } from './types'

export const RISK_CLASS: Record<RiskLevel, string> = {
  Safe: 'text-risk-safe border-risk-safe/40 bg-risk-safe/10',
  Low: 'text-risk-low border-risk-low/40 bg-risk-low/10',
  Medium: 'text-risk-medium border-risk-medium/40 bg-risk-medium/10',
  High: 'text-risk-high border-risk-high/40 bg-risk-high/10',
  Critical: 'text-risk-critical border-risk-critical/40 bg-risk-critical/10',
}
export const RISK_HEX: Record<RiskLevel, string> = {
  Safe: '#34c77b', Low: '#a3c74a', Medium: '#e6b33c', High: '#ec7c3a', Critical: '#ef4b4b',
}

export const fmtDate = (s?: string | null) =>
  s ? new Date(s).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—'
export const shortHash = (h?: string) => (h ? `${h.slice(0, 12)}…${h.slice(-6)}` : '—')
export const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`)

// Plain-language labels for authentication outcomes. "unknown" is never presented as a failure.
export const AUTH_TEXT: Record<string, { label: string; tone: 'good' | 'bad' | 'warn' | 'neutral' }> = {
  pass: { label: 'Passed', tone: 'good' },
  fail: { label: 'Failed', tone: 'bad' },
  softfail: { label: 'Soft fail', tone: 'warn' },
  neutral: { label: 'Neutral', tone: 'neutral' },
  none: { label: 'Not published', tone: 'warn' },
  unverifiable: { label: 'Unverifiable', tone: 'neutral' },
  unknown: { label: 'Unknown', tone: 'neutral' },
  error: { label: 'Invalid record', tone: 'warn' },
  skipped: { label: 'Not checked', tone: 'neutral' },
}
export const TONE_CLASS = {
  good: 'text-risk-safe', bad: 'text-risk-critical', warn: 'text-risk-medium', neutral: 'text-muted-foreground',
}
export const STATUS_TEXT: Record<string, string> = {
  ok: 'Live result', not_configured: 'Not configured', error: 'Lookup failed', skipped: 'Skipped',
  not_found: 'No record', unavailable: 'Unavailable',
}
export const SOURCE_TEXT: Record<string, string> = {
  upload: 'Upload', paste: 'Pasted', gmail: 'Gmail', outlook: 'Outlook', demo: 'Demo',
}
