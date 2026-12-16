"""
OSINT & Infrastructure Reconnaissance Tools for SPYDER Detective Mode & J.A.R.V.I.S.
Provides SSRF-guarded DNS/TLS inspection, IP/RDAP/Shodan InternetDB intelligence,
phone/crypto/hash/CVE inspection, OSINT dork suite generation, header grading, and IOC scanning.
"""

import asyncio
import ipaddress
import re
import socket
import ssl
from typing import Any
from urllib.parse import quote_plus, urlparse

import httpx

from crawlmind_api.core.config import settings
from crawlmind_api.core.security import SSRFValidationError, _is_restricted_ip, validate_url_safety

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
    """Queries crt.sh CT logs (with HackerTarget hostsearch fallback) for subdomains."""
    subs: set[str] = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=5.0, verify=settings.VERIFY_SSL) as client:
            resp = await client.get(url, headers={"User-Agent": settings.DEFAULT_USER_AGENT})
        if resp.status_code == 200:
            entries = resp.json()
            if isinstance(entries, list):
                for item in entries[:250]:
                    if not isinstance(item, dict):
                        continue
                    for line in str(item.get("name_value") or "").splitlines():
                        host = line.strip().lower().lstrip("*.")
                        if host and domain in host and " " not in host:
                            subs.add(host)
                            if len(subs) >= limit:
                                return sorted(subs)
    except (httpx.HTTPError, ValueError):
        pass

    if not subs:
        fallback_url = f"https://api.hackertarget.com/hostsearch/?q={quote_plus(domain)}"
        try:
            async with httpx.AsyncClient(timeout=4.5, verify=settings.VERIFY_SSL) as client:
                fb = await client.get(fallback_url, headers={"User-Agent": settings.DEFAULT_USER_AGENT})
            if fb.status_code == 200 and "API count exceeded" not in fb.text and "error" not in fb.text.lower()[:30]:
                for line in fb.text.splitlines():
                    host = line.split(",", 1)[0].strip().lower()
                    if host and domain in host and " " not in host:
                        subs.add(host)
                        if len(subs) >= limit:
                            break
        except httpx.HTTPError:
            pass

    return sorted(subs)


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


PHONE_COUNTRY_PREFIXES: list[tuple[str, str]] = [
    ("1", "United States / Canada (NANP)"),
    ("7", "Russia / Kazakhstan"),
    ("20", "Egypt"),
    ("27", "South Africa"),
    ("30", "Greece"),
    ("31", "Netherlands"),
    ("32", "Belgium"),
    ("33", "France"),
    ("34", "Spain"),
    ("39", "Italy"),
    ("41", "Switzerland"),
    ("44", "United Kingdom"),
    ("46", "Sweden"),
    ("47", "Norway"),
    ("48", "Poland"),
    ("49", "Germany"),
    ("52", "Mexico"),
    ("54", "Argentina"),
    ("55", "Brazil"),
    ("60", "Malaysia"),
    ("61", "Australia"),
    ("62", "Indonesia"),
    ("63", "Philippines"),
    ("64", "New Zealand"),
    ("65", "Singapore"),
    ("66", "Thailand"),
    ("81", "Japan"),
    ("82", "South Korea"),
    ("84", "Vietnam"),
    ("86", "China"),
    ("90", "Turkey"),
    ("91", "India"),
    ("92", "Pakistan"),
    ("94", "Sri Lanka"),
    ("98", "Iran"),
    ("234", "Nigeria"),
    ("254", "Kenya"),
    ("351", "Portugal"),
    ("353", "Ireland"),
    ("358", "Finland"),
    ("380", "Ukraine"),
    ("420", "Czechia"),
    ("852", "Hong Kong"),
    ("886", "Taiwan"),
    ("966", "Saudi Arabia"),
    ("971", "United Arab Emirates"),
    ("972", "Israel"),
    ("977", "Nepal"),
]
PHONE_COUNTRY_PREFIXES.sort(key=lambda item: len(item[0]), reverse=True)


async def fetch_rdap_ip(ip: str) -> dict[str, Any]:
    """Queries public RDAP for IP allocation block, network handle, name, and country."""
    try:
        async with httpx.AsyncClient(
            timeout=5.0, follow_redirects=True, verify=settings.VERIFY_SSL
        ) as client:
            resp = await client.get(
                f"https://rdap.org/ip/{ip}",
                headers={"User-Agent": settings.DEFAULT_USER_AGENT},
            )
        if resp.status_code != 200:
            return {}
        data = resp.json()
        if not isinstance(data, dict):
            return {}
        cidrs = data.get("cidr0_cidrs") or []
        cidr_str = None
        if isinstance(cidrs, list) and cidrs and isinstance(cidrs[0], dict):
            v4 = cidrs[0].get("v4prefix") or cidrs[0].get("v6prefix")
            ln = cidrs[0].get("length")
            if v4 and ln is not None:
                cidr_str = f"{v4}/{ln}"
        return {
            "handle": data.get("handle"),
            "name": data.get("name"),
            "country": data.get("country"),
            "type": data.get("type"),
            "cidr": cidr_str,
            "start_address": data.get("startAddress"),
            "end_address": data.get("endAddress"),
        }
    except (httpx.HTTPError, ValueError):
        return {}


async def run_ip_intel(target_ip_or_host: str) -> dict[str, Any]:
    """Runs SSRF-safe public IP/ASN/Port/CVE/RDAP intelligence inside SPYDER."""
    cleaned = target_ip_or_host.strip()
    if "://" in cleaned:
        cleaned = urlparse(cleaned).hostname or cleaned
    cleaned = cleaned.split("/", 1)[0].strip()
    if not cleaned:
        raise SSRFValidationError("Missing IP address or hostname.")

    resolved_host: str | None = None
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        ip_str = str(ip_obj)
    except ValueError:
        resolved_host = cleaned
        safe_url = validate_url_safety(cleaned)
        host = (urlparse(safe_url).hostname or cleaned).lower()
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            ip_str = str(infos[0][4][0]).split("%")[0]
            ip_obj = ipaddress.ip_address(ip_str)
        except (socket.gaierror, IndexError, ValueError) as exc:
            raise SSRFValidationError(f"Could not resolve '{cleaned}' to a public IP: {exc}") from exc

    if _is_restricted_ip(ip_obj) and not settings.ALLOW_PRIVATE_IPS:
        raise SSRFValidationError(f"Target IP '{ip_str}' belongs to a private or reserved range.")

    def _reverse_ptr() -> str | None:
        try:
            name, _, _ = socket.gethostbyaddr(ip_str)
            return name
        except (socket.herror, socket.gaierror, OSError):
            return None

    async def _fetch_geo() -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                r = await client.get(
                    f"http://ip-api.com/json/{ip_str}?fields=status,country,regionName,city,isp,org,as,asname,reverse,proxy,hosting"
                )
            if r.status_code == 200:
                payload = r.json()
                if isinstance(payload, dict) and payload.get("status") == "success":
                    return payload
        except (httpx.HTTPError, ValueError):
            pass
        return {}

    async def _fetch_bgp_asn() -> dict[str, Any]:
        """Queries RIPEstat prefix-overview with BGPView fallback for BGP ASN/prefix metadata."""
        try:
            async with httpx.AsyncClient(timeout=4.5, verify=settings.VERIFY_SSL) as client:
                r = await client.get(
                    f"https://stat.data.ripe.net/data/prefix-overview/data.json?resource={ip_str}",
                    headers={"User-Agent": settings.DEFAULT_USER_AGENT},
                )
            if r.status_code == 200 and isinstance(r.json(), dict):
                data = (r.json().get("data") or {})
                asns = data.get("asns") or []
                return {
                    "source": "RIPEstat",
                    "resource": data.get("resource"),
                    "announced": data.get("announced"),
                    "asns": [
                        {"asn": a.get("asn"), "holder": a.get("holder")}
                        for a in asns[:5]
                        if isinstance(a, dict)
                    ],
                }
        except (httpx.HTTPError, ValueError):
            pass
        return {}

    ptr, internetdb, rdap_ip, geo, bgp = await asyncio.gather(
        asyncio.to_thread(_reverse_ptr),
        fetch_shodan_internetdb(ip_str),
        fetch_rdap_ip(ip_str),
        _fetch_geo(),
        _fetch_bgp_asn(),
    )
    return {
        "input": target_ip_or_host.strip(),
        "resolved_from": resolved_host,
        "ip": ip_str,
        "reverse_ptr": ptr or geo.get("reverse"),
        "shodan_internetdb": internetdb,
        "rdap": rdap_ip,
        "geo_asn": geo,
        "bgp_asn": bgp,
        "open_ports_count": len(internetdb.get("ports") or []),
        "cve_count": len(internetdb.get("vulns") or []),
    }


def inspect_phone_number(phone: str) -> dict[str, Any]:
    """Performs E.164 normalization, country attribution, line-format validation & OSINT pivots."""
    raw = phone.strip()
    digits = re.sub(r"\D", "", raw)
    if len(digits) < 7 or len(digits) > 15:
        return {
            "input": raw,
            "valid_length": False,
            "error": "Phone numbers require 7 to 15 digits after stripping formatting.",
        }

    e164 = f"+{digits}"
    matched_code = None
    matched_country = "Unknown / Local National Format"
    if raw.startswith("+") or len(digits) >= 11:
        for code, region in PHONE_COUNTRY_PREFIXES:
            if digits.startswith(code):
                matched_code = f"+{code}"
                matched_country = region
                break

    national_number = digits[len(matched_code.lstrip("+")) :] if matched_code else digits
    likely_type = "Mobile / Direct Line (heuristic)" if 9 <= len(national_number) <= 10 else "Special / Extension / International"

    return {
        "input": raw,
        "valid_length": True,
        "e164": e164,
        "digits_only": digits,
        "country_code": matched_code,
        "country_region": matched_country,
        "national_number": national_number,
        "classification": likely_type,
        "search_formats": list(
            dict.fromkeys(
                [
                    e164,
                    digits,
                    f"\"+{digits}\"",
                    f"\"{national_number}\"",
                ]
            )
        ),
        "messaging_pivots": [
            {"platform": "WhatsApp Web Check", "target": f"https://wa.me/{digits}"},
            {"platform": "Telegram Phone Handle", "target": f"https://t.me/+{digits}"},
        ],
    }


async def inspect_crypto_address(address: str) -> dict[str, Any]:
    """Detects blockchain chain format and queries read-only public explorer telemetry."""
    addr = address.strip()
    chain = "unknown"
    valid_format = False
    balance_info: dict[str, Any] = {}

    if re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        chain = "ethereum_evm"
        valid_format = True
        try:
            async with httpx.AsyncClient(timeout=5.0, verify=settings.VERIFY_SSL) as client:
                r = await client.post(
                    "https://cloudflare-eth.com",
                    json={"jsonrpc": "2.0", "method": "eth_getBalance", "params": [addr, "latest"], "id": 1},
                )
                tx_r = await client.post(
                    "https://cloudflare-eth.com",
                    json={"jsonrpc": "2.0", "method": "eth_getTransactionCount", "params": [addr, "latest"], "id": 2},
                )
            if r.status_code == 200 and isinstance(r.json(), dict) and r.json().get("result"):
                wei = int(str(r.json()["result"]), 16)
                balance_info["eth_balance"] = round(wei / 1e18, 6)
            if tx_r.status_code == 200 and isinstance(tx_r.json(), dict) and tx_r.json().get("result"):
                balance_info["tx_count"] = int(str(tx_r.json()["result"]), 16)
        except (httpx.HTTPError, ValueError):
            balance_info["note"] = "Public EVM RPC temporarily unavailable."
    elif re.fullmatch(r"(bc1[ac-hj-np-z02-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})", addr):
        chain = "bitcoin"
        valid_format = True
        try:
            async with httpx.AsyncClient(timeout=5.0, verify=settings.VERIFY_SSL) as client:
                r = await client.get(f"https://blockstream.info/api/address/{addr}")
            if r.status_code == 200:
                data = r.json() or {}
                cs = data.get("chain_stats") or {}
                funded = int(cs.get("funded_txo_sum") or 0)
                spent = int(cs.get("spent_txo_sum") or 0)
                balance_info = {
                    "btc_balance": round((funded - spent) / 1e8, 8),
                    "total_received_btc": round(funded / 1e8, 8),
                    "tx_count": int(cs.get("tx_count") or 0),
                }
        except (httpx.HTTPError, ValueError):
            balance_info["note"] = "Blockstream read-only API temporarily unavailable."
    elif re.fullmatch(r"T[A-Za-z1-9]{33}", addr):
        chain = "tron"
        valid_format = True
    elif re.fullmatch(r"[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}", addr):
        chain = "monero"
        valid_format = True
    elif re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", addr):
        chain = "solana_base58_candidate"
        valid_format = True

    return {
        "address": addr,
        "chain": chain,
        "valid_format": valid_format,
        "telemetry": balance_info,
    }


async def analyze_hash_or_cve(indicator: str) -> dict[str, Any]:
    """Identifies hash algorithms / CVEs and queries live public threat-intel metadata."""
    val = indicator.strip()
    cve_match = re.fullmatch(r"CVE-\d{4}-\d{4,7}", val, re.IGNORECASE)
    if cve_match:
        cve_id = val.upper()
        details: dict[str, Any] = {}
        try:
            async with httpx.AsyncClient(timeout=5.0, verify=settings.VERIFY_SSL) as client:
                r = await client.get(f"https://cve.circl.ai/api/cve/{cve_id}")
            if r.status_code == 200 and isinstance(r.json(), dict):
                data = r.json()
                details = {
                    "cvss": data.get("cvss") or data.get("cvss3"),
                    "summary": data.get("summary") or (data.get("descriptions") or [{}])[0].get("value"),
                    "published": data.get("Published"),
                    "cwe": data.get("cwe"),
                    "references": (data.get("references") or [])[:8],
                }
        except (httpx.HTTPError, ValueError, IndexError, AttributeError):
            pass
        return {
            "indicator": cve_id,
            "kind": "cve",
            "details": details,
        }

    candidates: list[str] = []
    if re.fullmatch(r"[a-fA-F0-9]{32}", val):
        candidates = ["MD5", "NTLM", "LM", "MD4"]
    elif re.fullmatch(r"[a-fA-F0-9]{40}", val):
        candidates = ["SHA-1", "RIPEMD-160"]
    elif re.fullmatch(r"[a-fA-F0-9]{64}", val):
        candidates = ["SHA-256", "SHA3-256", "BLAKE2s"]
    elif re.fullmatch(r"[a-fA-F0-9]{128}", val):
        candidates = ["SHA-512", "SHA3-512", "Whirlpool"]
    elif re.fullmatch(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}", val):
        candidates = ["bcrypt"]

    threat_intel: dict[str, Any] = {}
    if any(c in ("MD5", "SHA-1", "SHA-256") for c in candidates):
        try:
            async with httpx.AsyncClient(timeout=4.5, verify=settings.VERIFY_SSL) as client:
                r = await client.post(
                    "https://mb-api.abuse.ch/api/v1/",
                    data={"query": "get_info", "hash": val},
                    headers={"User-Agent": settings.DEFAULT_USER_AGENT},
                )
            if r.status_code == 200 and isinstance(r.json(), dict):
                payload = r.json()
                threat_intel = {
                    "source": "MalwareBazaar (abuse.ch)",
                    "query_status": payload.get("query_status"),
                    "hits": (payload.get("data") or [])[:3],
                }
        except (httpx.HTTPError, ValueError):
            threat_intel = {"source": "MalwareBazaar (abuse.ch)", "query_status": "unavailable"}

    return {
        "indicator": val,
        "kind": "hash" if candidates else "unknown",
        "length": len(val),
        "possible_algorithms": candidates,
        "threat_intel": threat_intel,
    }


def build_osint_dork_suite(target: str) -> dict[str, Any]:
    """Builds defensive search-engine, code, cert, and archive dorks + instant links for a target."""
    cleaned = target.strip()
    if "://" in cleaned:
        domain = (urlparse(cleaned).hostname or cleaned).lower()
    else:
        domain = cleaned.split("/", 1)[0].strip().lower()

    groups: list[dict[str, Any]] = [
        {
            "category": "Exposed Documents & Indexes",
            "queries": [
                f"site:{domain} filetype:pdf OR filetype:xlsx OR filetype:docx",
                f'site:{domain} intitle:"index of"',
                f"site:{domain} ext:xml OR ext:json OR ext:txt",
            ],
        },
        {
            "category": "Auth, APIs & Configuration Surface",
            "queries": [
                f"site:{domain} inurl:login OR inurl:admin OR inurl:portal",
                f"site:{domain} inurl:api OR inurl:swagger OR inurl:graphql",
                f'site:{domain} intext:"security.txt" OR inurl:.well-known',
            ],
        },
        {
            "category": "Code Repositories & Email Mentions",
            "queries": [
                f'site:github.com "{domain}"',
                f'site:pastebin.com "{domain}"',
                f'"@{domain}"',
            ],
        },
        {
            "category": "Subdomains & Historical Archives",
            "queries": [
                f"site:*.{domain} -www",
                f"https://crt.sh/?q=%25.{domain}",
                f"https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json",
            ],
        },
    ]
    return {
        "target": target.strip(),
        "domain": domain,
        "dork_groups": groups,
    }
