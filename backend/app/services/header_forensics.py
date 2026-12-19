"""Received-chain analysis and deterministic header / URL / attachment anomaly rules."""
import ipaddress
import re
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime

from app.services.domains import BRANDS, FREEMAIL, SHORTENERS, classify_ip, org_domain
from app.services.parser import url_host

_FROM_PART = re.compile(r"\bfrom\s+(.*?)(?=\s\bby\b|\s\bwith\b|\s\bid\b|;|$)", re.I | re.S)
_BY = re.compile(r"\bby\s+([^\s;()]+)", re.I)
_BRACKET_IP = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]")
_ANY_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")

DANGEROUS_EXT = {".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".ps1", ".hta", ".iso", ".img",
                 ".lnk", ".jar", ".msi", ".com", ".pif", ".cpl", ".wsf", ".html", ".htm", ".shtml", ".svg", ".vhd"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm", ".xltm", ".ppsm"}
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "$": "s", "@": "a"})


def _valid_ip(s: str) -> str | None:
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def parse_hop(value: str) -> dict:
    flat = " ".join(value.split())
    from_part = (m.group(1) if (m := _FROM_PART.search(flat)) else "")
    by = (m.group(1) if (m := _BY.search(flat)) else "")
    ips = [ip for ip in (_valid_ip(x) for x in _BRACKET_IP.findall(from_part)) if ip]
    if not ips:
        ips = [ip for ip in (_valid_ip(x) for x in _ANY_IPV4.findall(from_part)) if ip]
    ts = None
    if ";" in flat:
        try:
            ts = parsedate_to_datetime(flat.rsplit(";", 1)[1].strip())
            ts = ts if ts.tzinfo else ts.replace(tzinfo=UTC)
        except Exception:
            ts = None
    # "from [192.168.1.20] ([198.51.100.200])": the HELO may be a private literal; the observed peer is routable
    ip = next((x for x in ips if classify_ip(x) in ("public", "documentation")), ips[0] if ips else None)
    return {"from_host": from_part.split()[0] if from_part.split() else "", "from_detail": from_part[:300],
            "by_host": by, "ip": ip, "ip_class": classify_ip(ip) if ip else None,
            "timestamp": ts.isoformat() if ts else None, "raw": flat[:1000]}


def analyze_received(received: list[str], headers: list[dict]) -> dict:
    """Hops are ordered newest (added by the final receiving server) to oldest."""
    hops = [parse_hop(v) for v in received[:60]]
    routable = ("public", "documentation")
    handoff_idx = next((i for i, h in enumerate(hops) if h["ip_class"] in routable), None)
    for i, h in enumerate(hops):
        h["trust"] = ("receiver" if handoff_idx is None or i < handoff_idx
                      else "handoff" if i == handoff_idx else "claimed_upstream")
    candidates = []
    if handoff_idx is not None:
        older = [h["ip"] for h in hops[handoff_idx + 1:] if h["ip_class"] in routable]
        if older:
            candidates.append({"ip": older[-1], "basis": "Earliest public IP in upstream Received headers "
                                                          "(claimed by sending side, can be forged)"})
    for h in headers:
        if h["name"].lower() in ("x-originating-ip", "x-sender-ip", "x-source-ip"):
            ip = _valid_ip(h["value"].strip(" []"))
            if ip and classify_ip(ip) in routable and ip not in [c["ip"] for c in candidates]:
                candidates.append({"ip": ip, "basis": f"{h['name']} header (set by sender's provider; unverified)"})
    handoff = hops[handoff_idx] if handoff_idx is not None else None
    return {"hops": hops, "handoff_ip": handoff["ip"] if handoff else None,
            "handoff_helo": handoff["from_host"] if handoff else None, "candidate_origins": candidates}


def _finding(fid: str, title: str, severity: str, detail: str) -> dict:
    return {"id": fid, "title": title, "severity": severity, "detail": detail}


def _levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_brand(domain: str) -> str | None:
    """Return the brand a domain imitates, if it is not one of that brand's real domains."""
    org = org_domain(domain)
    if not org:
        return None
    label = org.split(".")[0]
    norm = label.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    for brand, legit in BRANDS.items():
        if org in legit:
            return None
    tokens = re.split(r"[-_]+", norm)
    for brand in BRANDS:
        if len(brand) < 4:
            continue
        # short brands need an exact token ("chase" must not match "purchase")
        if brand in tokens or (len(brand) >= 6 and norm.startswith(brand)) or \
                (len(brand) >= 5 and _levenshtein(norm, brand) <= (1 if len(brand) < 8 else 2)):
            return brand
    return None


def _mentions_brand(text: str, brand: str) -> bool:
    words = re.findall(r"[a-z0-9]+", text.lower())
    return brand in words or (len(brand) >= 6 and brand in "".join(words))


def header_anomalies(parsed: dict, received: dict | None) -> list[dict]:
    out: list[dict] = []
    frm = parsed.get("from") or {}
    from_dom = frm.get("domain", "")
    from_org = org_domain(from_dom)

    for rt in parsed.get("reply_to", []):
        if from_org and org_domain(rt["domain"]) != from_org:
            out.append(_finding("reply_to_mismatch", "Replies go to a different domain", "high",
                                f"From is {frm.get('address')} but Reply-To is {rt['address']}."))
            break
    rp = parsed.get("return_path")
    if rp and from_org and org_domain(rp["domain"]) != from_org:
        out.append(_finding("return_path_mismatch", "Envelope sender differs from From domain", "info",
                            f"Return-Path is {rp['address']}. Common for mailing services; matters for SPF alignment."))
    if from_dom:
        if brand := lookalike_brand(from_dom):
            out.append(_finding("lookalike_domain", "Sender domain imitates a known brand", "high",
                                f"{from_dom} resembles '{brand}' but is not one of its domains."))
        if any(lbl.startswith("xn--") for lbl in from_dom.split(".")):
            out.append(_finding("punycode_domain", "Sender domain uses punycode (possible homograph)", "medium",
                                f"{from_dom} contains internationalised characters that can mimic Latin letters."))
    name = (frm.get("name") or "").lower()
    if name:
        embedded = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", name)
        if embedded and org_domain(embedded.group(1)) != from_org:
            out.append(_finding("display_name_impersonation", "Display name shows a different address", "high",
                                f"Display name '{frm.get('name')}' contains an address on {embedded.group(1)}, "
                                f"but the mail is from {from_dom}."))
        else:
            for brand, legit in BRANDS.items():
                if len(brand) >= 4 and _mentions_brand(name, brand) and from_org not in legit:
                    out.append(_finding("display_name_impersonation", "Display name uses a brand it is not sent by",
                                        "high", f"Display name mentions '{brand}' but the sender domain is {from_dom}."))
                    break
    if from_org in FREEMAIL:
        out.append(_finding("freemail_sender", "Sent from a free webmail account", "info",
                            f"{from_dom} is a consumer mailbox; unusual for corporate payment or executive requests."))
    mid = parsed.get("message_id", "")
    if mid and "@" in mid and from_org:
        mid_dom = mid.strip("<> ").rpartition("@")[2]
        if org_domain(mid_dom) not in (from_org, "") and org_domain(mid_dom) not in FREEMAIL:
            out.append(_finding("message_id_mismatch", "Message-ID domain differs from sender", "info",
                                f"Message-ID was generated by {mid_dom}."))
    if not parsed.get("content_only"):
        if not parsed.get("date"):
            out.append(_finding("missing_date", "Date header missing", "low", "Legitimate mail servers add a Date."))
        elif parsed.get("date_iso"):
            try:
                if datetime.fromisoformat(parsed["date_iso"]) > datetime.now(UTC) + timedelta(days=1):
                    out.append(_finding("future_date", "Date header is in the future", "low", parsed["date"]))
            except (TypeError, ValueError):
                pass
        if not parsed.get("received"):
            out.append(_finding("no_received", "No Received headers", "info",
                                "The message was not delivered through SMTP as-is (draft, export or fabricated), "
                                "so its origin cannot be traced."))
        elif received:
            times = [h["timestamp"] for h in received["hops"] if h["timestamp"]]
            for newer, older in zip(times, times[1:]):
                if datetime.fromisoformat(older) - datetime.fromisoformat(newer) > timedelta(minutes=10):
                    out.append(_finding("received_out_of_order", "Received timestamps out of order", "low",
                                        "An older hop claims a later time than a newer one; upstream headers may be "
                                        "forged or clocks are wrong."))
                    break
            if len(received["hops"]) > 15:
                out.append(_finding("many_hops", "Unusually long relay chain", "low",
                                    f"{len(received['hops'])} Received headers."))

    out.extend(url_findings(parsed.get("urls", [])))
    out.extend(attachment_findings(parsed.get("attachments", [])))
    return out


def url_findings(urls: list[dict]) -> list[dict]:
    out, seen = [], set()

    def add(fid, title, sev, detail):
        if fid not in seen:
            seen.add(fid)
            out.append(_finding(fid, title, sev, detail))

    for u in urls:
        host = u["domain"]
        for text in u.get("link_texts", []):
            m = re.search(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})", text.lower())
            if m and host and org_domain(m.group(1)) != org_domain(host):
                add("link_text_mismatch", "Link text shows a different site than it opens", "high",
                    f"Text says '{text[:80]}' but the link goes to {host}.")
        if host and classify_ip(host.strip("[]")) != "invalid":
            add("ip_literal_url", "Link points to a raw IP address", "medium", u["url"][:200])
        if org_domain(host) in SHORTENERS or host in SHORTENERS:
            add("url_shortener", "Link uses a URL shortener", "low", f"{host} hides the real destination.")
        if any(lbl.startswith("xn--") for lbl in host.split(".")):
            add("punycode_url", "Link domain uses punycode", "medium", host)
        if "@" in (u["url"].split("//", 1)[-1].split("/", 1)[0]):
            add("userinfo_url", "Link hides its host behind an @", "medium", u["url"][:200])
        if host and (brand := lookalike_brand(host)):
            add("lookalike_url", "Link domain imitates a known brand", "high", f"{host} resembles '{brand}'.")
    return out


def attachment_findings(attachments: list[dict]) -> list[dict]:
    out = []
    for a in attachments:
        name = a["filename"].lower()
        exts = re.findall(r"\.[a-z0-9]{1,5}", name)
        last = exts[-1] if exts else ""
        if last in DANGEROUS_EXT:
            double = len(exts) >= 2 and exts[-2] in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}
            out.append(_finding("dangerous_attachment", "Executable or script-capable attachment", "high",
                                f"{a['filename']}" + (" uses a double extension to look like a document." if double
                                                      else f" ({last}) can run code or phish when opened.")))
        elif last in MACRO_EXT:
            out.append(_finding("macro_document", "Macro-enabled Office document", "medium",
                                f"{a['filename']} can carry macros."))
    return out
