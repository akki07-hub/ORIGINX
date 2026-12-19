<p align="center"><img src="docs/brand/originx-logo.webp" width="360" alt="ORIGINX logo: an open envelope with a radar scope and an orange X target"></p>

# ORIGINX

**Trace the Origin. Expose the Threat.**

ORIGINX is an email threat-intelligence and digital-forensics platform. Submit an email (upload the original `.eml`,
paste content, or pick one from a connected Gmail inbox) and ORIGINX:

1. preserves the original bytes and records their SHA-256,
2. **independently verifies** SPF, DKIM and DMARC (DNS + cryptographic checks, not copied from headers),
3. walks the `Received` chain, separating the reliable *handoff* hop from forgeable upstream claims,
4. asks Claude Haiku for a contextual reading of the language (phishing, BEC, impersonation, payment fraud…),
5. looks up reputation and geolocation where providers are configured,
6. scores the email with a **transparent points table** you can audit,
7. correlates it with your earlier investigations into **evidence-backed campaigns**,
8. produces a forensic **PDF report**, with every step written to a hash-chained audit log.

Nothing is simulated. A provider without credentials says *not configured*; an undecidable check says *unknown* or
*unverifiable*, never *failed*.

---

## Architecture

```
frontend/   React 19 + TypeScript + Vite + Tailwind v4 + shadcn/ui, Recharts, Cytoscape.js, Leaflet/OpenStreetMap
backend/    FastAPI + Pydantic + async PyMongo
  app/core       config, MongoDB access (owner-scoped), sessions/CSRF/rate limits, hash-chained audit log
  app/services   parser · evidence · header_forensics · authentication (SPF/DKIM/DMARC) · origin (GeoLite2,
                 AbuseIPDB, VirusTotal) · ai (Claude) · scoring · correlation · report_pdf · netguard · pipeline
  app/routers    auth · investigations · insights (dashboard, campaigns, graph, map, audit) · reports ·
                 integrations (Gmail) · demo
  scripts/       setup_db.py (validators, indexes, least-privilege role; idempotent)
  demo_emails/   7 synthetic .eml files (RFC 2606 domains, RFC 5737 IPs)
  storage/       evidence, attachments and reports on disk, named by SHA-256 (git-ignored)
MongoDB     users, sessions, investigations, indicators, investigation_links, campaigns, reports,
            audit_logs, email_connections, oauth_states, intel_cache
```

All three submission paths call the same `run_investigation()` (`backend/app/services/pipeline.py`). Each stage
records its own status (`ok | not_configured | error | skipped …`), so one provider being down never fails the
investigation.

**Why MongoDB:** an investigation is one nested document: parsed email, hop chain, auth results, intel, AI output
and score breakdown. Indicators live in their own indexed collection so campaign matching is one query.
MongoDB doesn't enforce relationships, so every query goes through an owner-scoped helper, and each collection has
a `$jsonSchema` validator.

---

## Quick start (Windows / PowerShell)

Prerequisites: Python 3.12+, Node 22+, MongoDB 7+ running on `127.0.0.1:27017`.

```powershell
cd backend
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env        # then fill in whichever keys you have
.venv\Scripts\python.exe scripts\setup_db.py
.venv\Scripts\python.exe -m uvicorn app.main:app --port 8000
```

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173, create an account, then **Settings → Load demo data**.

The Vite dev server proxies `/api` to the backend, so the session cookie never crosses origins.

**Local dev account** (exists only in the MongoDB on the machine where it was created during development):
`analyst@example.com` / `originx-local-demo-2026`. Create your own on any other machine.

### Tests

```powershell
cd backend
.venv\Scripts\python.exe -m pytest -q
```

21 tests run against a throw-away `originx_test` database. They cover parsing of hostile input, Received-chain
trust, lookalike detection without false positives, DKIM/DMARC "unknown ≠ fail", scoring rules, campaign formation
(and non-formation on shared providers or Safe emails), PDF output, evidence tamper detection, cross-user isolation,
audit-chain tamper detection, OAuth state/PKCE and encrypted token storage, and the outbound-request allowlist.

---

## Configuration

| Variable | Enables |
|---|---|
| `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL` (default `claude-haiku-5-5`) | AI content analysis |
| `VIRUSTOTAL_API_KEY`, `VIRUSTOTAL_MAX_LOOKUPS` | IP / domain / URL reputation (lookup only, URLs are **never submitted**) |
| `ABUSEIPDB_API_KEY` | Sending-IP abuse reputation |
| `GEOIP_CITY_DB`, `GEOIP_ASN_DB` | Geolocation & ASN via local `.mmdb` files (DB-IP Lite or MaxMind GeoLite2) |
| `TOKEN_ENCRYPTION_KEY` + Google client ID/secret | Gmail integration |

Results are cached for 24 h in `intel_cache` to respect free-tier rate limits.

### Geolocation (DB-IP Lite or MaxMind GeoLite2)

Any MaxMind-format `.mmdb` City + ASN pair works. The default setup uses **DB-IP Lite**: free, no account,
CC BY 4.0. The map credits DB-IP as the license requires.

```powershell
New-Item -ItemType Directory -Force backend\geoip
curl.exe -o backend\geoip\dbip-city-lite.mmdb.gz https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz
curl.exe -o backend\geoip\dbip-asn-lite.mmdb.gz  https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz
```

Unzip both (7-Zip, or Python's `gzip`), then set `GEOIP_CITY_DB` and `GEOIP_ASN_DB` in `backend/.env` to the full
paths of the `.mmdb` files. DB-IP publishes a new file each month; change `2026-12` to the current month.
Alternatively use MaxMind **GeoLite2-City** and **GeoLite2-ASN** (free account). If you do, update the credit in
`frontend/src/components/OriginMap.tsx`. Lookups are local, so IPs never leave your machine. The UI and report state that a location describes network
infrastructure, not the attacker.

### Gmail

1. Google Cloud Console → new project → enable **Gmail API**.
2. OAuth consent screen: External, add yourself as a **test user**, scope `.../auth/gmail.readonly`.
3. Credentials → OAuth client (Web). Authorised redirect URI: `http://localhost:5173/api/integrations/gmail/callback`.
4. Put the client ID/secret and a `TOKEN_ENCRYPTION_KEY` in `backend/.env`, restart the backend.

`gmail.readonly` is a *restricted* scope: outside test users, Google requires app verification.
Outlook mail can still be investigated by saving it as `.eml` (File → Save As) and uploading it.

ORIGINX only lists messages and downloads the raw MIME of messages you click **Analyse** on. It never sends, moves,
deletes or modifies mail, and it does no background scanning.

### Securing MongoDB

MongoDB installs with access control **off**. Turn it on in this order: create the users first, while you can
still connect without a login.

1. Create the users (generated passwords, never printed):
   ```powershell
   .venv\Scripts\python.exe scripts\setup_db.py --provision
   ```
   | User | Can do | Stored in |
   |---|---|---|
   | `originx_admin` | everything (root) | `backend/.mongo-admin.env`. Move it to a password manager |
   | `originx_app` | read/write ORIGINX data; **only find + insert on `audit_logs`**; no drops, no other databases | `MONGO_URI` in `backend/.env` |
   | `originx_test` | owner of `originx_test` only | `MONGO_TEST_URI` in `backend/.env` |
2. In an **administrator** PowerShell, add this to `C:\Program Files\MongoDB\Server\<version>\bin\mongod.cfg`
   (replacing `#security:`), then run `Restart-Service MongoDB`:
   ```yaml
   security:
     authorization: enabled
   ```
3. Restart the API. Schema changes later: `python scripts/setup_db.py` (it uses the admin login automatically).

With this on, anonymous connections are refused and even the app itself cannot edit or delete audit entries.
Independently, every audit entry hashes the previous one, and **Digital Evidence** verifies the whole chain.

To undo: restore `mongod.cfg.bak-originx` next to `mongod.cfg` and restart the service.

---

## Deploy online (Render + MongoDB Atlas, free tiers)

One Docker container serves both the API and the built frontend from the same address, so session cookies stay
same-site. Evidence files are stored in MongoDB (GridFS), so nothing is lost when the host restarts.

1. **MongoDB Atlas:** create a free M0 cluster. Under *Database Access*, add a user with **readWrite** on database
   `originx`. Under *Network Access*, allow `0.0.0.0/0` (Render's free tier has no fixed IP; the password still protects
   the database). Copy the connection string (`mongodb+srv://…`).
2. **Render:** *New → Blueprint* → pick this GitHub repo. Render reads `render.yaml`, builds the `Dockerfile`, and asks
   for the secrets: paste `MONGO_URI` (from step 1) and `ANTHROPIC_API_KEY`. Leave the others blank if you don't use them.
3. **Gmail (optional):** in Google Cloud → your OAuth client, add the redirect URI
   `https://<your-app>.onrender.com/api/integrations/gmail/callback`, then set `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET`
   in Render.

The public URL, secure cookies and OAuth redirect are picked up automatically from Render's `RENDER_EXTERNAL_URL`.
On the free plan the app sleeps after ~15 minutes idle, so the first visit takes about a minute to wake it.
On Atlas the app user is plain `readWrite`, so the insert-only rule for `audit_logs` and evidence relies on the hash
chain and evidence hashes rather than on database permissions. Add an Atlas custom role to enforce it at the database.

---

## How scoring works

Points from independent signals, capped at 100. Unknown or unverifiable results add nothing.

| Signal | Points |
|---|---|
| DMARC fail, spoofed (no valid signature at all): domain policy reject/quarantine / other | 40 / 35 |
| DMARC fail but validly signed by another domain (forwarding, mailing lists) | 20 |
| SPF fail / softfail · DKIM signature invalid | 10 / 5 · 10 |
| No SPF, DKIM or DMARC at all | 8 |
| Reply-To on another domain · lookalike sender domain · brand display-name impersonation | 12 · 20 · 15 |
| Link text ≠ destination · IP-literal link · lookalike link · shortener | 10 · 8 · 15 · 4 |
| Executable/script attachment · macro document | 20 · 12 |
| VirusTotal ≥3 / ≥1 engines malicious · AbuseIPDB ≥75% / ≥25% on sending IP | 25 / 10 · 15 / 7 |
| Claude content analysis: `score × 0.5 × confidence` (1 / 0.75 / 0.5) | ≤ 50 |

Bands: Safe < 15 · Low 15–34 · Medium 35–54 · High 55–74 · Critical ≥ 75. **AI suspicion alone tops out at
Medium.** Reaching High needs corroborating technical evidence. AI indicators are only accepted with a verbatim quote,
and ORIGINX checks each quote really appears in the email. If most quotes don't, the AI contribution is halved.

## How campaigns form

| Strength | Evidence between two emails |
|---|---|
| Strong | same attachment SHA-256 · same exact non-generic URL |
| Moderate | same non-generic sender/reply-to/link domain · same non-provider IP · ≥ 60 % text similarity |
| Weak | 40–60 % similarity · same display name or sender address |

A pair is linked with ≥ 1 strong or ≥ 2 moderate pieces of evidence. Campaigns are connected groups of linked
**non-Safe** emails. Freemail, big-provider and brand domains and shared-infrastructure IPs never count.

---

## Security design

- **Untrusted input everywhere:** parser never raises on malformed mail; headers, bodies and attachments are capped.
- **No URL is ever fetched.** Outbound HTTP goes only to an allowlist of provider APIs, over HTTPS, without
  redirects, with timeouts and a 5 MB response cap (`netguard.py`). This removes the SSRF / DNS-rebinding surface
  by design.
- **HTML bodies:** sanitised with `nh3` (no scripts, images or live links), then rendered in a `sandbox=""` iframe
  with a `default-src 'none'` CSP.
- **Attachments** are stored as inert `.bin` files and never opened.
- **Prompt injection:** email content goes to Claude as delimited JSON data with explicit instructions to ignore
  embedded instructions. Output is schema-validated. Demo email 05 carries a hidden injection attempt.
- **Auth:** scrypt password hashes, random session tokens stored hashed, httpOnly SameSite=Lax cookie, CSRF header
  on state-changing requests, rate limits on login and submissions, owner-scoped queries (other users get `404`).
- **OAuth:** server-side code flow with single-use `state` + PKCE, read-only scopes, tokens Fernet-encrypted at rest.
- **Logs** record paths and error types, never email content.

## Honest limits

- SPF and DMARC are evaluated against **today's** DNS, which may differ from when the email was sent.
- A DKIM key that has been rotated away gives *unverifiable*, not *fail*.
- Pasted text can't be authenticated, and pasted raw source usually breaks DKIM.
- Geolocation locates infrastructure. VPNs, proxies and cloud hosts hide the real sender.
- Demo emails use reserved domains and documentation IPs, so their DNS checks return *none* and no reputation or map
  data exists. To see live intelligence, upload a real `.eml` (Gmail: ⋮ → *Download message*).
- Rate limiting is in-memory and the audit lock is per process. Run a single API worker, or move both to a shared
  store before scaling out.
- Content similarity is pairwise over a user's latest 500 investigations. Move to MinHash/LSH beyond that.
