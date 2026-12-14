"""
SpiderFoot-Inspired OSINT Correlation & Plain-English Risk Engine (MIT).
Analyzes crawled assets, Certificate Transparency subdomains, Shodan InternetDB ports/CVEs,
email authentication (SPF/DMARC), leaked secret patterns, and identity pivots to produce
clear, prioritized findings with friendly explanations and next-step Awesome OSINT Arsenal tools.
"""

import re
from typing import Any

from crawlmind_api.agent.osint_arsenal import recommend_tools_for_entity

EXPOSED_DB_PORTS: dict[int, str] = {
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    6380: "Redis TLS",
    27017: "MongoDB",
    27018: "MongoDB",
    1521: "Oracle DB",
    9200: "Elasticsearch",
}

REMOTE_ACCESS_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    3389: "RDP",
    5900: "VNC",
}

DEV_HOST_RE = re.compile(r"(?:^|[.-])(dev|test|staging|stage|uat|internal|sandbox|qa)(?:[.-]|$)", re.IGNORECASE)
SENSITIVE_PATH_RE = re.compile(r"(?:admin|login|backup|config|\.env|\.git|api|internal|debug|graphql)", re.IGNORECASE)


def correlate_osint_findings(
    *,
    recon_reports: list[dict[str, Any]] | None = None,
    ioc_findings: list[dict[str, Any]] | None = None,
    security_signals: list[dict[str, Any]] | None = None,
    identity_pivots: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Evaluates SpiderFoot-style multi-source correlations and returns sorted findings."""
    findings: list[dict[str, Any]] = []
    recons = recon_reports or []
    iocs = ioc_findings or []
    sigs = security_signals or []
    pivots = identity_pivots or []

    # 1. Secret / IOC leaks on crawled pages
    if iocs:
        findings.append(
            {
                "rule_id": "ioc_secret_exposure",
                "risk": "HIGH",
                "headline": f"Exposed token, secret, or sensitive pattern found ({len(iocs)} match(es))",
                "explanation": (
                    "Public web pages or scripts appear to mention API tokens, private IP addresses, "
                    "or sensitive config paths. Rotate exposed keys and remove them from public assets."
                ),
                "evidence": [f"{i.get('kind')}: {i.get('evidence')}" for i in iocs[:5]],
                "recommended_tools": [t["name"] for t in recommend_tools_for_entity("document", limit=3)],
            }
        )

    # 2. Shodan InternetDB CVEs, Databases, Remote Access Ports & Dev Subdomains
    for rep in recons:
        domain = str(rep.get("domain") or "target")
        for idb in rep.get("shodan_internetdb") or []:
            ip = str(idb.get("ip") or "")
            ports = [int(p) for p in (idb.get("ports") or []) if isinstance(p, (int, float))]
            vulns = [str(v) for v in (idb.get("vulns") or [])]

            db_hits = [f"{EXPOSED_DB_PORTS[p]} ({p})" for p in ports if p in EXPOSED_DB_PORTS]
            if db_hits:
                findings.append(
                    {
                        "rule_id": "database_exposed",
                        "risk": "HIGH",
                        "headline": f"Database port(s) exposed on {ip}: {', '.join(db_hits)}",
                        "explanation": (
                            "Database services should sit behind private firewalls or VPNs, not directly "
                            "on the public Internet."
                        ),
                        "evidence": [f"{domain} -> {ip}: {d}" for d in db_hits],
                        "recommended_tools": [t["name"] for t in recommend_tools_for_entity("ip", limit=3)],
                    }
                )

            remote_hits = [f"{REMOTE_ACCESS_PORTS[p]} ({p})" for p in ports if p in REMOTE_ACCESS_PORTS]
            if remote_hits:
                findings.append(
                    {
                        "rule_id": "remote_desktop_exposed",
                        "risk": "MEDIUM",
                        "headline": f"Remote management service exposed on {ip}: {', '.join(remote_hits)}",
                        "explanation": (
                            "Remote administration ports (SSH/RDP/VNC) attract automated brute-force bots "
                            "and should be restricted by IP allowlist or VPN."
                        ),
                        "evidence": [f"{domain} -> {ip}: {r}" for r in remote_hits],
                        "recommended_tools": [t["name"] for t in recommend_tools_for_entity("ip", limit=3)],
                    }
                )

            if vulns:
                findings.append(
                    {
                        "rule_id": "vulnerability_cves_reported",
                        "risk": "HIGH",
                        "headline": f"{len(vulns)} known CVE(s) associated with public IP {ip}",
                        "explanation": (
                            "Passive Shodan InternetDB telemetry links software banners on this IP with known "
                            "vulnerabilities. Verify patch levels cleanly."
                        ),
                        "evidence": vulns[:6],
                        "recommended_tools": [t["name"] for t in recommend_tools_for_entity("ip", limit=3)],
                    }
                )

        # Dev/test/staging subdomains in Certificate Transparency logs
        dev_subs = [str(s) for s in (rep.get("ct_subdomains") or []) if DEV_HOST_RE.search(str(s))]
        if dev_subs:
            findings.append(
                {
                    "rule_id": "dev_or_test_system",
                    "risk": "MEDIUM",
                    "headline": f"Development or staging hostnames found in TLS logs ({len(dev_subs)})",
                    "explanation": (
                        "Subdomains with dev/test/staging/internal in their names sometimes run weaker "
                        "authentication or older software than production."
                    ),
                    "evidence": dev_subs[:6],
                    "recommended_tools": [t["name"] for t in recommend_tools_for_entity("domain", limit=3)],
                }
            )

        # Weak email authentication (SPF/DMARC)
        doh = rep.get("dns_doh") or {}
        if doh and (not doh.get("spf_present") or not (doh.get("dmarc") or [])):
            findings.append(
                {
                    "rule_id": "weak_email_auth",
                    "risk": "MEDIUM",
                    "headline": f"Incomplete email spoofing protection (SPF/DMARC) on {domain}",
                    "explanation": (
                        "Without both SPF and DMARC DNS policies, external attackers may spoof emails "
                        "pretending to come from this domain."
                    ),
                    "evidence": [
                        f"SPF present={bool(doh.get('spf_present'))}",
                        f"DMARC records={len(doh.get('dmarc') or [])}",
                    ],
                    "recommended_tools": [t["name"] for t in recommend_tools_for_entity("email", limit=3)],
                }
            )

        # Sensitive disallowed paths inside robots.txt
        disallowed = (rep.get("robots_intelligence") or {}).get("disallowed_paths") or []
        sensitive_routes = [p for p in disallowed if SENSITIVE_PATH_RE.search(str(p))]
        if sensitive_routes:
            findings.append(
                {
                    "rule_id": "sensitive_robots_routes",
                    "risk": "INFO",
                    "headline": f"Notable routes listed in robots.txt on {domain} ({len(sensitive_routes)})",
                    "explanation": (
                        "Websites list paths they want search engines to ignore inside /robots.txt, "
                        "which often reveals login, admin, or API endpoints."
                    ),
                    "evidence": sensitive_routes[:8],
                    "recommended_tools": [t["name"] for t in recommend_tools_for_entity("domain", limit=3)],
                }
            )

    # 3. Pages served over unencrypted HTTP or weak security grades
    insecure_urls = [str(s.get("url")) for s in sigs if s.get("https") is False]
    if insecure_urls:
        findings.append(
            {
                "rule_id": "plaintext_http_endpoints",
                "risk": "MEDIUM",
                "headline": f"{len(insecure_urls)} endpoint(s) observed over unencrypted HTTP",
                "explanation": "Traffic over plain HTTP is readable in transit and lacks HTTPS/HSTS protection.",
                "evidence": insecure_urls[:5],
                "recommended_tools": [t["name"] for t in recommend_tools_for_entity("domain", limit=2)],
            }
        )

    # 4. Cross-platform digital footprint summary
    if pivots:
        findings.append(
            {
                "rule_id": "identity_footprint_cluster",
                "risk": "INFO",
                "headline": f"Identity graph built across {len(pivots)} seed handle/email target(s)",
                "explanation": (
                    "Matched accounts and linked domains are synced into your Knowledge Graph / HydraDB "
                    "so you can visually trace connections."
                ),
                "evidence": [f"{p.get('seed')} (+{p.get('triples_added', 0)} links)" for p in pivots[:5]],
                "recommended_tools": [t["name"] for t in recommend_tools_for_entity("username", limit=3)],
            }
        )

    rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    findings.sort(key=lambda f: rank.get(str(f.get("risk")), 4))
    return findings
