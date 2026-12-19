"""Parse untrusted email bytes into plain data. Never raises on malformed input."""
import hashlib
import re
from email import policy
from email.header import decode_header, make_header
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import PurePath
from urllib.parse import urlsplit

import nh3

MAX_HEADERS, MAX_HEADER_LEN, MAX_BODY, MAX_URLS = 400, 8000, 200_000, 200
URL_RE = re.compile(r"""https?://[^\s<>"'`{}|\\^\[\]]+""", re.I)
HEADER_LINE = re.compile(r"^[A-Za-z0-9-]{2,}:\s?", re.M)


def _decode(value) -> str:
    try:
        return str(make_header(decode_header(str(value))))[:MAX_HEADER_LEN]
    except Exception:
        return str(value)[:MAX_HEADER_LEN]


def _addresses(values: list[str]) -> list[dict]:
    out = []
    for name, addr in getaddresses(values):
        addr = addr.strip().lower()
        if addr:
            out.append({"name": name.strip(), "address": addr, "domain": addr.rpartition("@")[2]})
    return out


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[dict] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append({"href": self._href.strip(), "text": " ".join("".join(self._text).split())[:300]})
            self._href = None


def _part_text(part: Message) -> str:
    try:
        return part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")


def _collect_urls(text: str, html: str) -> list[dict]:
    urls: dict[str, dict] = {}

    def add(url: str, source: str, link_text: str = ""):
        url = url.rstrip(".,;:!?)'\"")
        if len(urls) >= MAX_URLS or not url.lower().startswith(("http://", "https://")):
            return
        entry = urls.setdefault(url, {"url": url, "domain": url_host(url), "sources": [], "link_texts": []})
        if source not in entry["sources"]:
            entry["sources"].append(source)
        if link_text and link_text not in entry["link_texts"]:
            entry["link_texts"].append(link_text)

    for m in URL_RE.finditer(text):
        add(m.group(0), "text")
    if html:
        anchors = _Anchors()
        try:
            anchors.feed(html)
        except Exception:
            pass
        for link in anchors.links:
            add(link["href"], "html_link", link["text"])
        for m in URL_RE.finditer(html):
            add(m.group(0), "html")
    return list(urls.values())


def sanitize_html(html: str) -> str:
    """Safe-to-display HTML: no scripts, no images (tracking pixels), links made inert."""
    tags = set(nh3.ALLOWED_TAGS) - {"img", "a"}
    return nh3.clean(html, tags=tags, attributes={"*": set()}, link_rel=None, strip_comments=True)


def parse_email(raw: bytes, *, pasted: bool = False) -> dict:
    raw_msg = BytesParser(policy=policy.compat32).parsebytes(raw)  # compat32 never raises on bad headers
    headers = [{"name": k, "value": _decode(v)} for k, v in list(raw_msg.items())[:MAX_HEADERS]]

    def all_of(name: str) -> list[str]:
        return [h["value"] for h in headers if h["name"].lower() == name.lower()]

    def first(name: str) -> str:
        vals = all_of(name)
        return vals[0] if vals else ""

    from_list = _addresses(all_of("From"))
    date_raw, date_iso = first("Date"), None
    try:
        date_iso = parsedate_to_datetime(date_raw).isoformat() if date_raw else None
    except Exception:
        pass

    text, html, attachments = "", "", []
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        parts = list(msg.walk())
    except Exception:
        parts = []
    for part in parts:
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        ctype = part.get_content_type()
        if filename or disposition == "attachment" or not ctype.startswith("text/"):
            data = part.get_payload(decode=True) or b""
            name = _decode(filename or "unnamed")
            attachments.append({"filename": PurePath(name.replace("\\", "/")).name[:255] or "unnamed",
                                "content_type": ctype, "size": len(data),
                                "sha256": hashlib.sha256(data).hexdigest(), "_data": data})
        elif ctype == "text/html":
            html += _part_text(part)
        else:
            text += _part_text(part)

    text, html = text[:MAX_BODY], html[:MAX_BODY]
    if not text and html:
        text = nh3.clean(html, tags=set())  # plain-text fallback for HTML-only mail
    return {
        "content_only": False,
        "pasted": pasted,
        "from": from_list[0] if from_list else None,
        "to": _addresses(all_of("To")),
        "cc": _addresses(all_of("Cc")),
        "reply_to": _addresses(all_of("Reply-To")),
        "return_path": (_addresses(all_of("Return-Path")) or [None])[0],
        "subject": first("Subject"),
        "date": date_raw,
        "date_iso": date_iso,
        "message_id": first("Message-ID"),
        "headers": headers,
        "received": all_of("Received"),
        "body_text": text,
        "body_html_safe": sanitize_html(html) if html else "",
        "urls": _collect_urls(text, html),
        "attachments": attachments,
        "defects": len(getattr(raw_msg, "defects", []) or []),
    }


def looks_like_full_email(text: str) -> bool:
    head = text.lstrip()[:5000].split("\n\n", 1)[0].replace("\r", "")
    lines = [ln for ln in head.split("\n") if ln and not ln[0].isspace()]
    return bool(lines) and sum(bool(HEADER_LINE.match(ln)) for ln in lines) >= 0.8 * len(lines) \
        and re.search(r"^(From|Received):", head, re.M | re.I) is not None


def parse_pasted(text: str) -> dict:
    if looks_like_full_email(text):
        return parse_email(text.encode("utf-8", errors="replace"), pasted=True)
    text = text[:MAX_BODY]
    return {"content_only": True, "pasted": True, "from": None, "to": [], "cc": [], "reply_to": [],
            "return_path": None, "subject": "", "date": "", "date_iso": None, "message_id": "", "headers": [],
            "received": [], "body_text": text, "body_html_safe": "", "urls": _collect_urls(text, ""),
            "attachments": [], "defects": 0}
