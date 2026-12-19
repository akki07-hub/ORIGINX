"""Domain/IP reference data and helpers shared by forensics, origin and correlation."""
import ipaddress
from functools import lru_cache

import tldextract

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # bundled public-suffix list, no network

FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
            "ymail.com", "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net",
            "mail.com", "zoho.com", "yandex.com", "yandex.ru", "rediffmail.com", "qq.com", "163.com"}

# Shared infrastructure: never evidence of a campaign on its own.
PROVIDER_DOMAINS = {"google.com", "googleusercontent.com", "outlook.com", "microsoft.com", "office.com",
                    "office365.com", "protection.outlook.com", "amazonaws.com", "amazonses.com", "cloudflare.com",
                    "sendgrid.net", "mailchimp.com", "mcsv.net", "mailgun.org", "sparkpostmail.com",
                    "salesforce.com", "exacttarget.com", "hubspot.com", "constantcontact.com", "w3.org",
                    "schemas.microsoft.com", "facebook.com", "linkedin.com", "twitter.com", "x.com",
                    "youtube.com", "instagram.com", "apple.com", "windows.net", "azurewebsites.net"}
PROVIDER_ASN_KEYWORDS = ("google", "microsoft", "amazon", "cloudflare", "sendgrid", "twilio", "mailchimp",
                         "rocket science", "mailgun", "sparkpost", "salesforce", "zoho", "yahoo", "oath",
                         "proofpoint", "mimecast", "akamai", "fastly", "digitalocean", "ovh", "hetzner", "apple")

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
              "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id", "lnkd.in"}

# brand keyword -> legitimate registered domains
# Aliases of one company share a single legit set (Outlook/Office 365 mail comes from microsoft.com, etc.).
_MICROSOFT = {"microsoft.com", "microsoftonline.com", "office.com", "live.com", "outlook.com", "office365.com",
              "sharepoint.com"}
_GOOGLE = {"google.com", "gmail.com", "youtube.com"}
BRANDS = {
    "paypal": {"paypal.com", "paypal.co.uk", "paypal.de", "paypal.fr", "paypal.it", "paypal.es", "paypal.com.au",
               "paypal-communication.com"},
    "microsoft": _MICROSOFT, "office365": _MICROSOFT, "outlook": _MICROSOFT,
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonses.com", "amazon.de", "amazon.fr", "amazon.it",
               "amazon.es", "amazon.ca", "amazon.com.au", "amazon.co.jp", "amazon.com.br"},
    "google": _GOOGLE, "gmail": _GOOGLE, "youtube": _GOOGLE, "netflix": {"netflix.com"}, "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"}, "linkedin": {"linkedin.com"}, "facebook": {"facebook.com", "facebookmail.com"},
    "instagram": {"instagram.com"}, "dhl": {"dhl.com"}, "fedex": {"fedex.com"}, "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"}, "bankofamerica": {"bankofamerica.com"}, "hsbc": {"hsbc.com", "hsbc.co.uk"},
    "adobe": {"adobe.com"}, "coinbase": {"coinbase.com"}, "binance": {"binance.com"},
    "hdfcbank": {"hdfcbank.com", "hdfcbank.net"}, "icicibank": {"icicibank.com", "icicibank.co.in"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
}
BRAND_DOMAINS = set().union(*BRANDS.values())

RESERVED_TLDS = {"example", "test", "invalid", "localhost", "local"}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


@lru_cache(maxsize=4096)
def org_domain(domain: str) -> str:
    """Registered domain (eSLD + public suffix), e.g. mail.corp.example.co.uk -> example.co.uk."""
    domain = (domain or "").lower().strip(".")
    if not domain:
        return ""
    if domain.rsplit(".", 1)[-1] in RESERVED_TLDS:
        parts = domain.split(".")
        return ".".join(parts[-2:])
    ext = _extract(domain)
    return ext.top_domain_under_public_suffix or domain


def is_reserved_domain(domain: str) -> bool:
    return (domain or "").lower().rstrip(".").rsplit(".", 1)[-1] in RESERVED_TLDS


def is_generic_domain(domain: str) -> bool:
    org = org_domain(domain)
    return org in FREEMAIL or org in PROVIDER_DOMAINS or org in BRAND_DOMAINS or domain in PROVIDER_DOMAINS


def classify_ip(value: str) -> str:
    """public | documentation | private | loopback | link_local | multicast | reserved | invalid."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "invalid"
    if any(ip in n for n in DOC_NETS if n.version == ip.version):
        return "documentation"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_global:
        return "public"
    return "private" if ip.is_private else "reserved"


def is_provider_org(name: str | None) -> bool:
    return bool(name) and any(k in name.lower() for k in PROVIDER_ASN_KEYWORDS)
