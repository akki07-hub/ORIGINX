"""Origin intelligence: IP classification, GeoLite2 geolocation, AbuseIPDB and VirusTotal reputation.

Every lookup records its source, timestamp and status. Missing credentials -> 'not_configured'; nothing is
ever filled in with guessed values.
"""
import asyncio
import base64
import logging
from functools import lru_cache

import maxminddb

from app.core.config import settings
from app.core.db import now
from app.services import netguard
from app.services.domains import classify_ip, is_generic_domain, is_provider_org, is_reserved_domain, org_domain

log = logging.getLogger("originx.origin")
VT = "https://www.virustotal.com/api/v3"


def _record(source: str, status: str, result: dict | None = None, note: str = "", cached: bool = False,
            looked_up_at=None) -> dict:
    return {"source": source, "status": status, "result": result or {}, "note": note, "cached": cached,
            "looked_up_at": looked_up_at or now()}


@lru_cache(maxsize=2)
def _reader(path: str):
    return maxminddb.open_database(path, mode=maxminddb.MODE_MMAP)  # mmap: don't load 125 MB into a small host's RAM


GEO_SOURCE = "Geolocation database"


def geolocate(ip: str) -> dict:
    if not settings.geoip_city_db:
        return _record(GEO_SOURCE, "not_configured", note="Set GEOIP_CITY_DB to a City .mmdb file (DB-IP Lite or GeoLite2)")
    try:
        reader = _reader(settings.geoip_city_db)
        city = reader.get(ip) or {}
        asn = _reader(settings.geoip_asn_db).get(ip) or {} if settings.geoip_asn_db else {}
        db_type = reader.metadata().database_type  # e.g. "DBIP-City-Lite" or "GeoLite2-City"
    except Exception as e:
        return _record(GEO_SOURCE, "error", note=f"Database error: {type(e).__name__}")
    if not city and not asn:
        return _record(GEO_SOURCE, "not_found", note="IP not in database")
    credit = " IP Geolocation by DB-IP (CC BY 4.0)." if db_type.upper().startswith("DBIP") else ""
    loc = city.get("location", {})
    return _record(f"{db_type} (local database)", "ok", {
        "country": city.get("country", {}).get("names", {}).get("en"),
        "country_code": city.get("country", {}).get("iso_code"),
        "city": city.get("city", {}).get("names", {}).get("en"),
        "latitude": loc.get("latitude"), "longitude": loc.get("longitude"),
        "accuracy_radius_km": loc.get("accuracy_radius"),
        "asn": asn.get("autonomous_system_number"), "as_org": asn.get("autonomous_system_organization"),
    }, note="Locates network infrastructure, not a person. VPNs, proxies and cloud hosts hide the real sender." + credit)


async def _cached(db, key: str, fetch) -> dict:
    hit = await db.intel_cache.find_one({"key": key})
    if hit:
        return {**hit["result"], "cached": True}
    rec = await fetch()
    if rec["status"] in ("ok", "not_found"):
        await db.intel_cache.update_one({"key": key}, {"$set": {"result": rec, "looked_up_at": rec["looked_up_at"]}},
                                        upsert=True)
    return rec


async def abuseipdb(db, ip: str) -> dict:
    if not settings.abuseipdb_api_key:
        return _record("AbuseIPDB", "not_configured", note="Set ABUSEIPDB_API_KEY to enable")

    async def fetch():
        try:
            r = await netguard.request("GET", "https://api.abuseipdb.com/api/v2/check",
                                       params={"ipAddress": ip, "maxAgeInDays": 90},
                                       headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"})
        except Exception as e:
            return _record("AbuseIPDB", "error", note=f"Request failed: {type(e).__name__}")
        if r.status_code != 200:
            return _record("AbuseIPDB", "error", note=f"HTTP {r.status_code}")
        d = r.json().get("data", {})
        return _record("AbuseIPDB", "ok", {k: d.get(k) for k in (
            "abuseConfidenceScore", "totalReports", "lastReportedAt", "countryCode", "isp", "usageType",
            "domain", "isTor", "isWhitelisted")})
    return await _cached(db, f"abuseipdb:ip:{ip}", fetch)


def _vt_stats(attrs: dict) -> dict:
    s = attrs.get("last_analysis_stats", {})
    return {"malicious": s.get("malicious", 0), "suspicious": s.get("suspicious", 0),
            "harmless": s.get("harmless", 0), "undetected": s.get("undetected", 0),
            "reputation": attrs.get("reputation")}


async def virustotal(db, kind: str, value: str, budget: list[int]) -> dict:
    if not settings.virustotal_api_key:
        return _record("VirusTotal", "not_configured", note="Set VIRUSTOTAL_API_KEY to enable")
    key = f"virustotal:{kind}:{value}"
    hit = await db.intel_cache.find_one({"key": key})
    if hit:
        return {**hit["result"], "cached": True}
    if budget[0] <= 0:
        return _record("VirusTotal", "skipped", note="Lookup budget for this investigation used "
                                                     "(free API tier allows 4 requests per minute)")
    budget[0] -= 1
    path = {"ip": f"ip_addresses/{value}", "domain": f"domains/{value}",
            "url": "urls/" + base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")}[kind]

    async def fetch():
        try:
            r = await netguard.request("GET", f"{VT}/{path}", headers={"x-apikey": settings.virustotal_api_key})
        except Exception as e:
            return _record("VirusTotal", "error", note=f"Request failed: {type(e).__name__}")
        if r.status_code == 404:
            return _record("VirusTotal", "not_found",
                           note="Not in VirusTotal's dataset. ORIGINX does not submit URLs, because phishing links "
                                "can carry the recipient's identity.")
        if r.status_code == 429:
            return _record("VirusTotal", "error", note="Rate limited by VirusTotal")
        if r.status_code != 200:
            return _record("VirusTotal", "error", note=f"HTTP {r.status_code}")
        a = r.json().get("data", {}).get("attributes", {})
        extra = {"ip": {"as_owner": a.get("as_owner"), "asn": a.get("asn"), "country": a.get("country")},
                 "domain": {"registrar": a.get("registrar"), "creation_date": a.get("creation_date"),
                            "categories": list(set((a.get("categories") or {}).values()))[:5]},
                 "url": {"final_url": a.get("last_final_url"), "title": a.get("title")}}[kind]
        return _record("VirusTotal", "ok", {**_vt_stats(a), **extra})
    return await _cached(db, key, fetch)


async def gather_origin(db, parsed: dict, received: dict | None) -> dict:
    budget = [settings.virustotal_max_lookups]
    ip_roles: dict[str, dict] = {}
    if received and received.get("handoff_ip"):
        ip_roles[received["handoff_ip"]] = {"role": "handoff", "basis": "Connected to the receiving mail server "
                                                                        "(recorded by the recipient's server)"}
    for c in (received or {}).get("candidate_origins", []):
        ip_roles.setdefault(c["ip"], {"role": "candidate_origin", "basis": c["basis"]})

    ips = []
    for ip, meta in list(ip_roles.items())[:5]:
        cls = classify_ip(ip)
        entry = {"ip": ip, **meta, "classification": cls, "lookups": [], "shared_infrastructure": False}
        if cls != "public":
            entry["note"] = ("Documentation range (RFC 5737) used by synthetic demo data — not looked up"
                             if cls == "documentation" else f"{cls} address — not routable, not looked up")
        ips.append(entry)

    domains: dict[str, set] = {}
    frm = parsed.get("from") or {}
    for role, dom in [("from", frm.get("domain")), *[("reply_to", r["domain"]) for r in parsed.get("reply_to", [])],
                      ("return_path", (parsed.get("return_path") or {}).get("domain"))]:
        if dom:
            domains.setdefault(org_domain(dom), set()).add(role)
    for u in parsed.get("urls", []):
        if u["domain"] and classify_ip(u["domain"].strip("[]")) == "invalid":
            domains.setdefault(org_domain(u["domain"]), set()).add("link")
    domain_list = [{"domain": d, "roles": sorted(r), "generic": is_generic_domain(d),
                    "reserved": is_reserved_domain(d), "lookups": []} for d, r in list(domains.items())[:10]]
    url_list = [{"url": u["url"], "domain": u["domain"], "lookups": []} for u in parsed.get("urls", [])
                if not is_generic_domain(u["domain"]) and not is_reserved_domain(u["domain"])][:8]

    async def ip_job(e):
        if e["classification"] != "public":
            return
        e["lookups"].append(geolocate(e["ip"]))
        e["lookups"].extend(await asyncio.gather(abuseipdb(db, e["ip"]), virustotal(db, "ip", e["ip"], budget)))

    async def dom_job(e):
        if e["reserved"]:
            e["note"] = "Reserved test domain (RFC 2606) — not looked up"
        elif e["generic"] and "from" not in e["roles"]:
            e["note"] = "Well-known shared/provider domain — not looked up"
        else:
            e["lookups"].append(await virustotal(db, "domain", e["domain"], budget))

    # Priority for the limited VirusTotal budget: handoff IP, sender domains, then links.
    for e in ips:
        await ip_job(e)
    for e in sorted(domain_list, key=lambda d: ("from" not in d["roles"] and "reply_to" not in d["roles"])):
        await dom_job(e)
    for e in url_list:
        e["lookups"].append(await virustotal(db, "url", e["url"], budget))

    map_points = []
    for e in ips:
        for lk in e["lookups"]:
            r = lk["result"]
            if lk["status"] == "ok" and r.get("latitude") is not None:  # geolocation records carry coordinates
                map_points.append({"ip": e["ip"], "role": e["role"], "lat": r["latitude"], "lon": r["longitude"],
                                   "city": r.get("city"), "country": r.get("country"),
                                   "accuracy_radius_km": r.get("accuracy_radius_km")})
            org = r.get("as_org") or r.get("as_owner") or r.get("isp")
            if is_provider_org(org):
                e["shared_infrastructure"] = True
                e["provider"] = org
    return {"ips": ips, "domains": domain_list, "urls": url_list, "map_points": map_points,
            "disclaimer": "Geolocation identifies network infrastructure, not the attacker's physical location."}
