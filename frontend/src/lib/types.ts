// Mirrors the FastAPI response shapes (backend/app/routers/*).
export type RiskLevel = 'Safe' | 'Low' | 'Medium' | 'High' | 'Critical'
export type StageStatus = 'ok' | 'unavailable' | 'not_configured' | 'error' | 'skipped' | 'not_found'
export type Address = { name: string; address: string; domain: string }

export type Summary = {
  id: string; created_at: string; status: 'processing' | 'completed' | 'failed'; source: string; is_demo: boolean
  email_date?: string | null; snippet?: string; attachments?: string[]
  risk_score: number | null; risk_level: RiskLevel | null; category: string | null; campaign_id: string | null
  subject: string; from: Address | null; content_only: boolean; sha256: string
  auth: { spf?: string; dkim?: string; dmarc?: string }; ai_status?: StageStatus
}

export type Lookup = { source: string; status: StageStatus; result: Record<string, unknown>; note: string; cached: boolean; looked_up_at: string }
export type Hop = { from_host: string; from_detail: string; by_host: string; ip: string | null; ip_class: string | null; timestamp: string | null; raw: string; trust: 'receiver' | 'handoff' | 'claimed_upstream' }
export type Finding = { id: string; title: string; severity: 'info' | 'low' | 'medium' | 'high'; detail: string }
export type AuthCheck = { result: string; reason?: string; [k: string]: unknown }
export type Breakdown = { signal: string; points: number; source: string; evidence: string }
export type AIIndicator = { type: string; evidence: string; explanation: string; evidence_verified: boolean }

export type Investigation = {
  id: string; created_at: string; completed_at?: string; status: Summary['status']; source: string; filename?: string
  is_demo: boolean; error?: string; risk_score?: number; risk_level?: RiskLevel; category?: string
  recommended_action?: string; campaign_id?: string | null
  evidence: { sha256: string; size: number; path: string; stored_at: string }
  evidence_checks?: { status: string; checked_at: string; expected: string; actual: string | null }[]
  timeline: { at: string; event: string; detail: string }[]
  parsed?: {
    content_only: boolean; pasted: boolean; from: Address | null; to: Address[]; cc: Address[]; reply_to: Address[]
    return_path: Address | null; subject: string; date: string; message_id: string
    headers: { name: string; value: string }[]; body_text: string; body_html_safe: string
    urls: { url: string; domain: string; sources: string[]; link_texts: string[] }[]
    attachments: { filename: string; content_type: string; size: number; sha256: string }[]
  }
  received?: { hops: Hop[]; handoff_ip: string | null; candidate_origins: { ip: string; basis: string }[] } | null
  authentication?: { spf: AuthCheck; dkim: AuthCheck & { signatures: AuthCheck[] }; dmarc: AuthCheck
    reported: { authserv_id: string; trusted: boolean; results: Record<string, string>; raw: string }[] }
  header_findings?: Finding[]
  ai?: { status: StageStatus; source: string; note?: string; body_truncated?: boolean
    result?: { threat_score: number; confidence: string; primary_category: string; detected_threats: string[]
      indicators: AIIndicator[]; summary: string; recommended_action: string; prompt_injection_attempt: boolean } }
  origin?: {
    ips: { ip: string; role: string; basis: string; classification: string; lookups: Lookup[]; shared_infrastructure: boolean; provider?: string; note?: string }[]
    domains: { domain: string; roles: string[]; generic: boolean; reserved: boolean; lookups: Lookup[]; note?: string }[]
    urls: { url: string; domain: string; lookups: Lookup[] }[]
    map_points: MapPoint[]; disclaimer: string
  }
  score?: { score: number; risk_level: RiskLevel; breakdown: Breakdown[]; method: string }
}

export type MapPoint = { ip: string; role: string; lat: number; lon: number; city?: string; country?: string; accuracy_radius_km?: number; investigation_id?: string; risk_level?: RiskLevel; subject?: string }
export type Evidence = { type: string; value: string; strength: 'strong' | 'moderate' | 'weak'; detail: string }
export type Campaign = { id: string; name: string; members: string[]; confidence: string; shared_indicators: (Evidence & { seen_in_links: number })[]; first_seen: string; last_seen: string; max_risk_score: number; is_demo: boolean; member_details?: Summary[]; links?: { a: string; b: string; strength: string; evidence: Evidence[] }[] }
export type GraphEl = { data: Record<string, unknown> & { id: string } }
export type Report = { id: string; investigation_id: string; created_at: string; sha256: string; size: number; risk_level?: RiskLevel; subject?: string }
export type Status = Record<string, { configured: boolean; detail: string }>
