# ORIGINX — Design

*Trace the Origin. Expose the Threat.* — approved 2026-12-19

## Intent

A competition-ready email threat-intelligence and forensics platform. A user submits an email
(upload `.eml`, paste, or pick from Gmail/Outlook) and gets an explainable verdict backed by
independently verified technical checks, origin intelligence, campaign links, preserved
evidence and a PDF report. Judges must see a reliable end-to-end investigation, not breadth.

**Anti-goals:** fake results, invented reputation/geolocation, decorative buttons, an LLM
deciding the verdict alone, anything presented as live when it was not checked.

## Approaches considered

| Option | Trade-off | Decision |
|---|---|---|
| PostgreSQL + SQLAlchemy + Alembic (original spec) | Strong relational constraints; needs install | Rejected by user |
| **MongoDB + PyMongo async + Pydantic** | Investigation is naturally one nested document; constraints enforced in code + JSON-schema validators | **Chosen by user**; MongoDB 9.0 already running locally |
| MongoDB + Beanie ODM | Less boilerplate, extra dependency | Not needed |

## Constraints found

- MongoDB 9.0.4 runs locally on 127.0.0.1:27017 **with authentication disabled**. The setup
  script creates an app user whose role can only *insert* into `audit_logs`; this is only
  enforced once the user enables `security.authorization` (README explains). Independently,
  the audit log is **hash-chained** so tampering is detectable either way.
- Python 3.14 (`py`), Node 24. No Docker.
- SPF/DMARC are evaluated against **current** DNS, labelled as such. DKIM key-not-found is
  `unverifiable`, never `fail`.

## Architecture

```
frontend/  Vite + React + TS + Tailwind + shadcn/ui, Recharts, Cytoscape.js, Leaflet/OSM
backend/   FastAPI
  app/core      config, db (owner-scoped access), security (sessions, CSRF, rate limit), audit
  app/services  parser, evidence, header_forensics, authentication (SPF/DKIM/DMARC),
                origin (GeoLite2, AbuseIPDB, VirusTotal), ai (Claude Haiku), scoring,
                correlation, report_pdf, mailbox (Gmail, Graph)
  app/routers   auth, investigations, dashboard, campaigns, evidence, reports, integrations, demo
  scripts       setup_db.py (validators, indexes, roles — idempotent), seed_demo.py
  demo_emails   synthetic .eml files (RFC 2606 domains, RFC 5737 documentation IPs)
  storage/      evidence files (outside DB), named by SHA-256
```

One pipeline (`services/pipeline.py`) serves upload, paste and mailbox sources. Each stage
records `status: ok | unavailable | not_configured | error | skipped` so partial failure never
kills an investigation.

### Collections

`users`, `sessions`, `email_connections` (Fernet-encrypted tokens), `investigations`
(parsed email, auth results, header findings, origin intel, AI analysis, score breakdown,
evidence metadata, timeline), `indicators` (one row per investigation×indicator, indexed by
`owner_id,type,value`), `campaigns` (members + evidence, embedded), `reports`, `audit_logs`.
Every query goes through an owner-scoped helper; every document carries `owner_id`.

### Security decisions

- Sessions: random token in httpOnly, SameSite=Lax cookie, stored hashed in Mongo; state-changing
  requests need `X-Requested-With` header (CSRF). Passwords: stdlib `scrypt`.
- **Email URLs are never fetched.** URL intelligence = VirusTotal lookup by URL id only (no
  submission — phishing links may carry victim tokens). Outbound HTTP only to an allowlist of
  provider hosts with timeouts and size caps → SSRF surface removed by design.
- HTML bodies sanitized server-side (`nh3`), remote images stripped, rendered in a sandboxed
  iframe. Attachments stored as inert `.bin`, never opened.
- Email content passed to Claude inside delimited untrusted-data blocks; output validated by
  Pydantic; invalid output → AI stage `error`, not guessed.
- Upload limit 10 MB, `.eml`/`message/rfc822` only; in-memory rate limits on login/upload.
- Logs never contain body content.

### Received-chain / origin

Topmost `Received` with a public `from` IP = **handoff IP** (added by the receiving server,
most reliable; SPF evaluated on it). Lower hops = **claimed by upstream servers, forgeable**;
the earliest public IP (and `X-Originating-IP`) = **candidate origin**. Private/reserved IPs
classified and never looked up. ASN names of big providers (Google, Microsoft, Amazon, …) mark
**shared infrastructure**. Geolocation = MaxMind GeoLite2 local DB if configured; UI states it
locates network infrastructure, not a person.

`Authentication-Results` headers: shown as *reported by <authserv-id>*; trusted only when the
email came via the Gmail/Graph integration and the authserv-id belongs to that provider.

### Scoring (transparent points table, cap 100)

| Signal | Points |
|---|---|
| DMARC fail, policy reject/quarantine / none | 20 / 12 |
| SPF fail / softfail | 10 / 5 |
| DKIM signature invalid | 10 |
| No SPF, DKIM or DMARC at all | 8 |
| Reply-To domain ≠ From domain | 12 |
| Lookalike / punycode sender domain | 20 / 10 |
| Display-name brand impersonation | 15 |
| Link text domain ≠ href domain / IP-literal URL / shortener | 10 / 8 / 4 |
| Dangerous attachment / macro document | 20 / 12 |
| VirusTotal ≥3 engines malicious / ≥1 | 25 / 10 |
| AbuseIPDB confidence ≥75 / ≥25 (handoff IP) | 15 / 7 |
| Claude analysis | `ai_score × 0.5 × confidence (1 / .75 / .5)` → max 50 |

Unknown results add 0. Bands: Safe <15, Low 15–34, Medium 35–54, High 55–74, Critical ≥75.
Consequence (deliberate): **AI suspicion alone tops out at Medium**; High needs corroboration.

### Campaign correlation

Indicator links between two of a user's investigations:
- **Strong:** same attachment SHA-256; same exact URL (non-shortener, non-generic domain).
- **Moderate:** same non-generic sender/reply-to/URL domain; same non-provider IP; body
  similarity (word-shingle Jaccard) ≥ 0.6.
- **Weak:** similarity 0.4–0.6; same display name or sender local-part.
Freemail and big-provider domains/IPs are excluded. A pair is *linked* with ≥1 strong or ≥2
moderate; campaigns = connected components of linked pairs, recomputed per user after each
investigation; every edge stores its evidence. Graph API returns email/IP/domain/URL/hash/
campaign nodes for Cytoscape.

### Evidence & audit

Original bytes saved once at `storage/evidence/<owner>/<sha256>.eml`; verify endpoint
recomputes and compares. Timeline per investigation. Audit log is append-only in code, entries
hash-chained (`hash = sha256(prev_hash + entry)`), verifiable via API. UI wording: a hash
proves the stored bytes are unchanged since upload, not that the email is authentic or legal
chain of custody.

### Integrations

Gmail (`gmail.readonly`) and Microsoft Graph (`Mail.Read`) via server-side OAuth with state +
PKCE, using `httpx` (no vendor SDKs). User lists recent messages, selects, analyses (raw MIME
fed into the same pipeline). No send/modify/delete; no background scanning.

### Demo data

Synthetic emails flagged `is_demo`, badge in UI, one-click reset. They go through the real
pipeline — so DNS checks on `.example` domains honestly return `none`, and provider lookups
without keys say `not configured`.

## Left to the builder

Exact UI layout within the SOC style (dark navy/charcoal, cyan accents); component structure;
wording of findings; test selection.

## Build order

1 Foundation → 2 Core investigation → 3 Forensics + origin → 4 Correlation → 5 Reports/audit →
6 Gmail/Outlook → 7 Demo data, tests, README. Each phase ends runnable and tested.
