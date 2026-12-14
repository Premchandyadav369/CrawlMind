"""
OSINT & Infrastructure Reconnaissance Tools for CrawlMind Detective Mode & J.A.R.V.I.S.
Provides SSRF-guarded DNS/TLS inspection, robots.txt route discovery,
security header grading, tech stack fingerprinting, and redacted IOC scanning.
"""

import asyncio
import re
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

import httpx

from crawlmind_api.core.config import settings
from crawlmind_api.core.security import validate_url_safety

IOC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("bearer_jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("private_ipv4_leak", re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")),
    ("config_or_env_ref", re.compile(r"(?:/\.env\b|/\.git/config\b|swagger-ui|graphql|wp-admin)", re.IGNORECASE)),
]


def _redact_secret(val: str) -> str:
    if len(val) <= 8:
        return val
    return f"{val[:4]}...{val[-4:]}"


def scan_ioc_and_secrets(text: str) -> list[dict[str, str]]:
    """Scans crawled content for exposed IOCs, internal paths, and secret token patterns."""
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for kind, pattern in IOC_PATTERNS:
        for match in pattern.findall(text[:50_000]):
            raw = str(match)
            redacted = _redact_secret(raw) if "token" in kind or "key" in kind or "jwt" in kind else raw
            sig = (kind, redacted)
            if sig not in seen:
                seen.add(sig)
                findings.append({"kind": kind, "evidence": redacted})
                if len(findings) >= 25:
                    return findings
    return findings


def grade_security_headers(headers: dict[str, Any], https: bool = True) -> dict[str, Any]:
    """Evaluates HTTP response security posture and technology fingerprints."""
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    checks = {
        "https": https,
        "hsts": "strict-transport-security" in lower,
        "csp": "content-security-policy" in lower,
        "x_frame_options": "x-frame-options" in lower,
        "x_content_type_options": "x-content-type-options" in lower,
        "referrer_policy": "referrer-policy" in lower,
    }
    score = sum(1 for ok in checks.values() if ok)
    grade_map = {6: "A", 5: "A-", 4: "B", 3: "C", 2: "D", 1: "E", 0: "F"}
    tech_stack: list[str] = []
    if lower.get("server"):
        tech_stack.append(f"server:{lower['server']}")
    if lower.get("x-powered-by"):
        tech_stack.append(f"powered_by:{lower['x-powered-by']}")
    return {
        "grade": grade_map.get(score, "F"),
        "score": score,
        "max_score": len(checks),
        "checks": checks,
        "missing": [k for k, present in checks.items() if not present],
        "tech_stack": tech_stack,
    }


def _sync_dns_and_tls(host: str, port: int, use_tls: bool) -> dict[str, Any]:
    info: dict[str, Any] = {
        "host": host,
        "ips": [],
        "tls": None,
    }
    try:
        resolved = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        info["ips"] = sorted({str(item[4][0]) for item in resolved})[:8]
    except socket.gaierror as exc:
        info["dns_error"] = str(exc)

    if use_tls:
        ctx = ssl.create_default_context()
        try:
            with (
                socket.create_connection((host, port), timeout=2.5) as sock,
                ctx.wrap_socket(sock, server_hostname=host) as ssock,
            ):
                cert: dict[str, Any] = ssock.getpeercert() or {}
                raw_subject = cert.get("subject") or ()
                raw_issuer = cert.get("issuer") or ()
                raw_sans = cert.get("subjectAltName") or ()
                subject: dict[str, str] = {
                    str(item[0][0]): str(item[0][1])
                    for item in raw_subject
                    if isinstance(item, tuple) and item and isinstance(item[0], tuple) and len(item[0]) >= 2
                }
                issuer: dict[str, str] = {
                    str(item[0][0]): str(item[0][1])
                    for item in raw_issuer
                    if isinstance(item, tuple) and item and isinstance(item[0], tuple) and len(item[0]) >= 2
                }
                sans: list[str] = [
                    str(entry[1])
                    for entry in raw_sans
                    if isinstance(entry, tuple) and len(entry) >= 2
                ][:8]
                info["tls"] = {
                    "common_name": subject.get("commonName"),
                    "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                    "not_after": cert.get("notAfter"),
                    "san_count": len(raw_sans),
                    "sans_sample": sans,
                }
        except (OSError, ssl.SSLError) as exc:
            info["tls_error"] = str(exc)
    return info


async def inspect_robots_hidden_routes(safe_url: str) -> dict[str, Any]:
    """Fetches /robots.txt purely as OSINT intelligence to uncover disallowed/hidden paths."""
    parsed = urlparse(safe_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    disallowed: list[str] = []
    sitemaps: list[str] = []
    status_code: int | None = None
    try:
        async with httpx.AsyncClient(
            timeout=4.0, follow_redirects=False, verify=settings.VERIFY_SSL
        ) as client:
            resp = await client.get(robots_url, headers={"User-Agent": settings.DEFAULT_USER_AGENT})
            status_code = resp.status_code
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    stripped = line.strip()
                    low = stripped.lower()
                    if low.startswith("disallow:"):
                        path = stripped.split(":", 1)[1].strip()
                        if path:
                            disallowed.append(path)
                    elif low.startswith("sitemap:"):
                        sm = stripped.split(":", 1)[1].strip()
                        if sm:
                            sitemaps.append(sm)
    except httpx.HTTPError as exc:
        return {"robots_url": robots_url, "error": str(exc), "disallowed_paths": [], "sitemaps": []}

    return {
        "robots_url": robots_url,
        "status_code": status_code,
        "disallowed_paths": list(dict.fromkeys(disallowed))[:25],
        "sitemaps": list(dict.fromkeys(sitemaps))[:10],
    }


async def fetch_crtsh_subdomains(domain: str, limit: int = 25) -> list[str]:
    """Queries crt.sh Certificate Transparency JSON logs for subdomains (no API key)."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=5.0, verify=settings.VERIFY_SSL) as client:
            resp = await client.get(url, headers={"User-Agent": settings.DEFAULT_USER_AGENT})
        if resp.status_code != 200:
            return []
        entries = resp.json()
        if not isinstance(entries, list):
            return []
        subs: set[str] = set()
        for item in entries[:250]:
            if not isinstance(item, dict):
                continue
            for line in str(item.get("name_value") or "").splitlines():
                host = line.strip().lower().lstrip("*.")
                if host and domain in host and " " not in host:
                    subs.add(host)
                    if len(subs) >= limit:
                        return sorted(subs)
        return sorted(subs)
    except (httpx.HTTPError, ValueError):
        return []


async def fetch_shodan_internetdb(ip: str) -> dict[str, Any]:
    """Queries Shodan's free zero-key InternetDB for open ports, hostnames, CPEs & CVEs."""
    url = f"https://internetdb.shodan.io/{ip}"
    try:
        async with httpx.AsyncClient(timeout=4.0, verify=settings.VERIFY_SSL) as client:
            resp = await client.get(url, headers={"User-Agent": settings.DEFAULT_USER_AGENT})
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, dict):
                return {
                    "ip": ip,
                    "ports": (data.get("ports") or [])[:25],
                    "vulns": (data.get("vulns") or [])[:20],
                    "cpes": (data.get("cpes") or [])[:12],
                    "hostnames": (data.get("hostnames") or [])[:12],
                    "tags": (data.get("tags") or [])[:10],
                }
        return {"ip": ip, "ports": [], "vulns": []}
    except (httpx.HTTPError, ValueError):
        return {"ip": ip, "ports": [], "vulns": []}


async def fetch_rdap_domain(domain: str) -> dict[str, Any]:
    """Queries public RDAP (structured WHOIS replacement) for registrar and dates."""
    url = f"https://rdap.org/domain/{domain}"
    try:
        async with httpx.AsyncClient(
            timeout=5.0, follow_redirects=True, verify=settings.VERIFY_SSL
        ) as client:
            resp = await client.get(url, headers={"User-Agent": settings.DEFAULT_USER_AGENT})
        if resp.status_code != 200:
            return {}
        data = resp.json()
        if not isinstance(data, dict):
            return {}
        events = {
            str(ev.get("eventAction")): ev.get("eventDate")
            for ev in (data.get("events") or [])
            if isinstance(ev, dict)
        }
        nameservers = [
            str(ns.get("ldhName")).lower()
            for ns in (data.get("nameservers") or [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ][:8]
        registrar = None
        for ent in data.get("entities") or []:
            if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                    for prop in vcard[1]:
                        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                            registrar = str(prop[3])
                            break
        return {
            "registrar": registrar,
            "status": (data.get("status") or [])[:6],
            "nameservers": nameservers,
            "registered_at": events.get("registration"),
            "expires_at": events.get("expiration"),
        }
    except (httpx.HTTPError, ValueError):
        return {}


async def fetch_dns_records_doh(domain: str) -> dict[str, Any]:
    """Queries Google DNS-over-HTTPS for MX, NS, SPF, DMARC & verification TXT tokens."""
    records: dict[str, Any] = {"mx": [], "txt": [], "dmarc": [], "spf_present": False}
    try:
        async with httpx.AsyncClient(timeout=4.0, verify=settings.VERIFY_SSL) as client:
            mx_req = client.get(f"https://dns.google/resolve?name={domain}&type=MX")
            txt_req = client.get(f"https://dns.google/resolve?name={domain}&type=TXT")
            dmarc_req = client.get(f"https://dns.google/resolve?name=_dmarc.{domain}&type=TXT")
            mx_res, txt_res, dmarc_res = await asyncio.gather(mx_req, txt_req, dmarc_req)

        if mx_res.status_code == 200:
            ans = (mx_res.json() or {}).get("Answer") or []
            records["mx"] = [str(a.get("data")) for a in ans if isinstance(a, dict) and a.get("data")][:10]
        if txt_res.status_code == 200:
            ans = (txt_res.json() or {}).get("Answer") or []
            txts = [str(a.get("data")).strip('"') for a in ans if isinstance(a, dict) and a.get("data")][:15]
            records["txt"] = txts
            records["spf_present"] = any("v=spf1" in t.lower() for t in txts)
        if dmarc_res.status_code == 200:
            ans = (dmarc_res.json() or {}).get("Answer") or []
            records["dmarc"] = [str(a.get("data")).strip('"') for a in ans if isinstance(a, dict) and a.get("data")][:5]
    except (httpx.HTTPError, ValueError):
        pass
    return records


async def fetch_security_txt(safe_url: str) -> dict[str, Any]:
    """Fetches RFC 9116 /.well-known/security.txt disclosure contacts & PGP keys."""
    parsed = urlparse(safe_url)
    sec_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/security.txt"
    contacts: list[str] = []
    policies: list[str] = []
    try:
        async with httpx.AsyncClient(
            timeout=4.0, follow_redirects=False, verify=settings.VERIFY_SSL
        ) as client:
            resp = await client.get(sec_url, headers={"User-Agent": settings.DEFAULT_USER_AGENT})
        if resp.status_code == 200:
            for line in resp.text.splitlines():
                low = line.strip().lower()
                if low.startswith("contact:"):
                    contacts.append(line.split(":", 1)[1].strip())
                elif low.startswith("policy:"):
                    policies.append(line.split(":", 1)[1].strip())
    except httpx.HTTPError:
        return {"found": False, "url": sec_url}
    return {
        "found": bool(contacts or policies),
        "url": sec_url,
        "contacts": contacts[:6],
        "policies": policies[:4],
    }


async def fetch_wayback_snapshots(domain: str, limit: int = 12) -> list[dict[str, str]]:
    """Queries Internet Archive Wayback CDX API for historical captured endpoints."""
    url = (
        f"https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json"
        f"&fl=timestamp,original,statuscode&collapse=urlkey&limit={limit}"
    )
    try:
        async with httpx.AsyncClient(timeout=5.0, verify=settings.VERIFY_SSL) as client:
            resp = await client.get(url, headers={"User-Agent": settings.DEFAULT_USER_AGENT})
        if resp.status_code != 200:
            return []
        rows = resp.json()
        if not isinstance(rows, list) or len(rows) < 2:
            return []
        out: list[dict[str, str]] = []
        for row in rows[1 : limit + 1]:
            if isinstance(row, list) and len(row) >= 3:
                out.append(
                    {
                        "timestamp": str(row[0]),
                        "url": str(row[1]),
                        "status": str(row[2]),
                    }
                )
        return out
    except (httpx.HTTPError, ValueError):
        return []


async def run_domain_recon(target_url: str, deep: bool = True) -> dict[str, Any]:
    """Runs SSRF-safe end-to-end passive OSINT recon on a public URL."""
    safe_url = validate_url_safety(target_url)
    parsed = urlparse(safe_url)
    host = (parsed.hostname or "").lower()
    use_tls = parsed.scheme == "https"
    port = parsed.port or (443 if use_tls else 80)

    dns_tls, robots_intel = await asyncio.gather(
        asyncio.to_thread(_sync_dns_and_tls, host, port, use_tls),
        inspect_robots_hidden_routes(safe_url),
    )

    subdomains: list[str] = []
    rdap_info: dict[str, Any] = {}
    dns_doh: dict[str, Any] = {}
    security_txt: dict[str, Any] = {}
    wayback_urls: list[dict[str, str]] = []
    internetdb_reports: list[dict[str, Any]] = []

    if deep:
        (
            subdomains,
            rdap_info,
            dns_doh,
            security_txt,
            wayback_urls,
        ) = await asyncio.gather(
            fetch_crtsh_subdomains(host),
            fetch_rdap_domain(host),
            fetch_dns_records_doh(host),
            fetch_security_txt(safe_url),
            fetch_wayback_snapshots(host),
        )
        public_ips = [ip for ip in (dns_tls.get("ips") or []) if ":" not in str(ip)][:2]
        if public_ips:
            internetdb_reports = list(
                await asyncio.gather(*(fetch_shodan_internetdb(str(ip)) for ip in public_ips))
            )

    header_audit: dict[str, Any] = {}
    http_status: int | None = None
    try:
        async with httpx.AsyncClient(
            timeout=5.0, follow_redirects=True, verify=settings.VERIFY_SSL
        ) as client:
            resp = await client.get(safe_url, headers={"User-Agent": settings.DEFAULT_USER_AGENT})
            http_status = resp.status_code
            header_audit = grade_security_headers(dict(resp.headers), https=use_tls)
    except httpx.HTTPError as exc:
        header_audit = {"error": str(exc)}

    return {
        "target_url": safe_url,
        "domain": host,
        "http_status": http_status,
        "dns_tls": dns_tls,
        "robots_intelligence": robots_intel,
        "security_posture": header_audit,
        "ct_subdomains": subdomains,
        "rdap": rdap_info,
        "dns_doh": dns_doh,
        "security_txt": security_txt,
        "wayback_snapshots": wayback_urls,
        "shodan_internetdb": internetdb_reports,
    }
