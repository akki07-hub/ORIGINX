"""Independent SPF / DKIM / DMARC evaluation. Results are verified here, not copied from the email's headers.

Result vocabulary: pass | fail | softfail | neutral | none | unverifiable | unknown | error | skipped.
'unknown' / 'unverifiable' mean "could not decide" and must never be shown as a failure.
"""
import re

import dkim
import dns.exception
import dns.resolver
import spf

from app.core.config import settings
from app.services.domains import is_reserved_domain, org_domain

TRUSTED_AUTHSERV = {"gmail": ("mx.google.com",)}


def _resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.lifetime = r.timeout = settings.dns_timeout
    return r


def txt_records(name: str) -> tuple[list[str] | None, str | None]:
    """(records, error). records=[] means the name has no TXT; None means lookup failed."""
    try:
        answer = _resolver().resolve(name, "TXT")
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answer], None
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], None
    except (dns.exception.Timeout, dns.resolver.NoNameservers) as e:
        return None, type(e).__name__
    except dns.exception.DNSException as e:
        return None, type(e).__name__


def _tags(sig: str) -> dict:
    return {k.strip().lower(): "".join(v.split()) for k, v in
            (p.split("=", 1) for p in sig.split(";") if "=" in p)}


def verify_dkim(raw: bytes | None, headers: list[dict], pasted: bool) -> dict:
    sigs = [h["value"] for h in headers if h["name"].lower() == "dkim-signature"]
    if raw is None:
        return {"result": "skipped", "reason": "No original message bytes", "signatures": []}
    if not sigs:
        return {"result": "none", "reason": "Message has no DKIM signature", "signatures": []}
    results = []
    d = dkim.DKIM(raw, timeout=int(settings.dns_timeout) or 1)
    for idx, sig in enumerate(sigs[:5]):
        t = _tags(sig)
        domain, selector = t.get("d", "").lower(), t.get("s", "")
        entry = {"domain": domain, "selector": selector, "algorithm": t.get("a", "")}
        # dkimpy swallows a missing key and returns False, so look the key up ourselves first
        name = f"{selector}._domainkey.{domain}"
        recs, err = txt_records(name)
        key = next((r for r in recs or [] if _tags(r).get("p")), None)
        if err:
            entry.update(result="unknown", reason=f"DNS lookup failed ({err})")
        elif key is None:
            entry.update(result="unverifiable", reason=f"No public key at {name} (key not published or revoked; "
                                                       "it may have been rotated since sending)")
        else:
            try:
                ok = d.verify(idx=idx, dnsfunc=lambda n, timeout=5: key.encode())
                entry.update(result="pass" if ok else "fail",
                             reason="Signature valid against key published in DNS" if ok
                             else "Signature does not match message content (altered in transit or forged)")
            except dkim.KeyFormatError as e:
                entry.update(result="fail", reason=f"Invalid key record: {e}")
            except dkim.DKIMException as e:
                entry.update(result="fail", reason=str(e)[:200])
            except Exception as e:  # malformed signatures from untrusted mail
                entry.update(result="error", reason=f"Could not evaluate signature: {type(e).__name__}")
        if pasted and entry["result"] == "fail":
            entry.update(result="unverifiable",
                         reason="Pasted text changes whitespace/line endings, so a signature mismatch is expected; "
                                "upload the original .eml to verify DKIM")
        results.append(entry)
    order = ["pass", "fail", "unverifiable", "unknown", "error"]
    overall = next(r for r in order if any(s["result"] == r for s in results))
    return {"result": overall, "reason": "Best result across signatures", "signatures": results}


def verify_spf(ip: str | None, mail_from: str | None, helo: str | None) -> dict:
    if not ip:
        return {"result": "skipped", "reason": "No connecting IP found in Received headers"}
    sender = mail_from or (f"postmaster@{helo}" if helo else "")
    if not sender:
        return {"result": "unknown", "reason": "No envelope sender (Return-Path) to evaluate"}
    domain = sender.rpartition("@")[2]
    if is_reserved_domain(domain):
        return {"result": "none", "reason": f"{domain} is a reserved test domain with no DNS", "ip": ip,
                "domain": domain, "evaluated_against": "current DNS"}
    try:
        result, explanation = spf.check2(i=ip, s=sender, h=helo or domain, timeout=settings.dns_timeout,
                                         querytime=settings.dns_timeout * 3)
    except Exception as e:
        return {"result": "unknown", "reason": f"SPF evaluation error: {type(e).__name__}", "ip": ip, "domain": domain}
    mapped = {"temperror": "unknown", "permerror": "error"}.get(result, result)
    return {"result": mapped, "raw_result": result, "reason": explanation, "ip": ip, "domain": domain,
            "evaluated_against": "current DNS (records may have changed since the email was sent)"}


def _dmarc_record(domain: str) -> tuple[dict | None, str, str | None]:
    for candidate in dict.fromkeys([domain, org_domain(domain)]):
        recs, err = txt_records(f"_dmarc.{candidate}")
        if err:
            return None, candidate, err
        for r in recs or []:
            if r.lower().startswith("v=dmarc1"):
                return {k.strip().lower(): v.strip() for k, v in
                        (p.split("=", 1) for p in r.split(";") if "=" in p)}, candidate, None
    return None, domain, None


def _aligned(a: str, b: str, mode: str) -> bool:
    return a == b if mode == "s" else org_domain(a) == org_domain(b)


def evaluate_dmarc(from_domain: str | None, spf_res: dict, dkim_res: dict) -> dict:
    if not from_domain:
        return {"result": "skipped", "reason": "No From domain"}
    if is_reserved_domain(from_domain):
        return {"result": "none", "reason": f"{from_domain} is a reserved test domain with no DNS",
                "policy": None}
    rec, where, err = _dmarc_record(from_domain)
    if err:
        return {"result": "unknown", "reason": f"DNS lookup failed ({err})", "policy": None}
    if rec is None:
        return {"result": "none", "reason": f"{from_domain} publishes no DMARC policy", "policy": None}
    adkim, aspf = rec.get("adkim", "r").lower(), rec.get("aspf", "r").lower()
    policy = (rec.get("sp") if where != from_domain and rec.get("sp") else rec.get("p", "none")).lower()
    spf_ok = spf_res.get("result") == "pass" and _aligned(spf_res.get("domain", ""), from_domain, aspf)
    dkim_ok = any(s["result"] == "pass" and _aligned(s["domain"], from_domain, adkim)
                  for s in dkim_res.get("signatures", []))
    detail = {"policy": policy, "record_domain": where, "adkim": adkim, "aspf": aspf,
              "spf_aligned": spf_ok, "dkim_aligned": dkim_ok, "evaluated_against": "current DNS"}
    if spf_ok or dkim_ok:
        return {"result": "pass", "reason": "Authenticated domain aligns with the From address", **detail}
    undecided = {"unknown", "unverifiable", "skipped", "error"}
    # a mechanism we could not decide might have passed; only call fail when every one was decided
    if spf_res.get("result") in undecided or any(s["result"] in undecided for s in dkim_res.get("signatures", [])):
        return {"result": "unknown", "reason": "SPF or DKIM could not be evaluated, so alignment is undecided",
                **detail}
    return {"result": "fail", "reason": "No aligned SPF or DKIM pass for the From domain", **detail}


AR_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)


def reported_results(headers: list[dict], source: str) -> list[dict]:
    """Authentication-Results headers as reported by servers. Only the topmost one, from the mailbox
    provider we fetched it from, is trusted: anything lower could have been written by the sender."""
    out = []
    ars = [h["value"] for h in headers if h["name"].lower() == "authentication-results"]
    for i, value in enumerate(ars[:5]):
        authserv = value.split(";", 1)[0].strip() if ";" in value else ""
        if "=" in authserv:
            authserv = ""  # Microsoft style: no authserv-id
        trusted = i == 0 and source in TRUSTED_AUTHSERV and any(
            authserv.lower().endswith(s) for s in TRUSTED_AUTHSERV[source])
        out.append({"authserv_id": authserv or "(not stated)", "trusted": trusted, "position": i,
                    "results": {k.lower(): v.lower() for k, v in AR_RESULT.findall(value)}, "raw": value[:1500]})
    return out


def check_authentication(raw: bytes | None, parsed: dict, received: dict | None, source: str) -> dict:
    if parsed.get("content_only"):
        reason = "Pasted content has no headers; authentication cannot be checked"
        skip = {"result": "skipped", "reason": reason}
        return {"spf": skip, "dkim": {**skip, "signatures": []}, "dmarc": skip, "reported": []}
    rp = parsed.get("return_path")
    spf_res = verify_spf(received.get("handoff_ip") if received else None, rp["address"] if rp else None,
                         received.get("handoff_helo") if received else None)
    dkim_res = verify_dkim(raw, parsed["headers"], parsed.get("pasted", False))
    from_dom = (parsed.get("from") or {}).get("domain")
    return {"spf": spf_res, "dkim": dkim_res, "dmarc": evaluate_dmarc(from_dom, spf_res, dkim_res),
            "reported": reported_results(parsed["headers"], source)}
