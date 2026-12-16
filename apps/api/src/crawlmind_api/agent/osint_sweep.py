"""
Unified Auto-OSINT Target Sweep Pipeline for SPYDER.
Automatically detects target indicator type (GitHub profile URL, domain/URL, IPv4/IPv6,
email, @username, phone number, crypto wallet, hash, or CVE), fans out in parallel across
passive OSINT modules, runs risk correlation, and syncs discovered intelligence into HydraDB.
"""

import asyncio
import ipaddress
import logging
import re
import time
import uuid
from typing import Any

import httpx

from crawlmind_api.agent.identity_osint import (
    EMAIL_RE,
    run_identity_pivot,
    scan_email,
    scan_username,
)
from crawlmind_api.agent.osint_arsenal import recommend_tools_for_entity
from crawlmind_api.agent.osint_correlator import correlate_osint_findings
from crawlmind_api.agent.osint_tools import (
    analyze_hash_or_cve,
    build_osint_dork_suite,
    inspect_crypto_address,
    inspect_phone_number,
    run_domain_recon,
    run_ip_intel,
)
from crawlmind_api.core.config import settings
from crawlmind_api.core.security import SSRFValidationError, validate_url_safety
from crawlmind_api.core.storage import storage
from crawlmind_api.graph.extractor import EntityTriple
from crawlmind_api.graph.hydradb import sanitize_namespace
from crawlmind_api.graph.store import knowledge_graph_store

logger = logging.getLogger("crawlmind.osint_sweep")

GITHUB_URL_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)(?:/([A-Za-z0-9._-]+))?/?$",
    re.IGNORECASE,
)
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{128}|\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53})$")
CRYPTO_RE = re.compile(r"^(?:0x[a-fA-F0-9]{40}|bc1[ac-hj-np-z02-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|T[A-Za-z1-9]{33})$")
PHONE_RE = re.compile(r"^\+?[0-9][0-9\-\s().]{6,18}[0-9]$")


def classify_osint_target(raw: str) -> tuple[str, str]:
    """Determines (indicator_type, normalized_value) from any OSINT input."""
    cleaned = raw.strip()
    gh = GITHUB_URL_RE.match(cleaned)
    if gh and gh.group(1).lower() not in {"orgs", "topics", "explore", "marketplace", "settings", "features"}:
        return "github_profile", gh.group(1)

    if EMAIL_RE.match(cleaned):
        return "email", cleaned.lower()

    if CVE_RE.match(cleaned) or HASH_RE.match(cleaned):
        return "cve_or_hash", cleaned

    if CRYPTO_RE.match(cleaned):
        return "crypto", cleaned

    candidate_ip = cleaned.split("/", 1)[0]
    try:
        ipaddress.ip_address(candidate_ip)
        return "ip", candidate_ip
    except ValueError:
        pass

    if PHONE_RE.match(cleaned) and not cleaned.startswith("http"):
        return "phone", cleaned

    if "://" in cleaned or ("." in cleaned and not cleaned.startswith("@") and " " not in cleaned):
        return "domain_url", cleaned

    return "username", cleaned.lstrip("@")


async def _fetch_github_dossier(handle: str) -> dict[str, Any]:
    """Queries public GitHub profile, repos, orgs, and public push-event attributions."""
    headers = {"User-Agent": settings.DEFAULT_USER_AGENT, "Accept": "application/vnd.github+json"}
    try:
        async with httpx.AsyncClient(timeout=6.0, verify=settings.VERIFY_SSL) as client:
            u_resp, r_resp, o_resp, e_resp = await asyncio.gather(
                client.get(f"https://api.github.com/users/{handle}", headers=headers),
                client.get(
                    f"https://api.github.com/users/{handle}/repos?sort=updated&per_page=10",
                    headers=headers,
                ),
                client.get(f"https://api.github.com/users/{handle}/orgs", headers=headers),
                client.get(f"https://api.github.com/users/{handle}/events/public?per_page=15", headers=headers),
            )
        if u_resp.status_code != 200:
            return {"status_code": u_resp.status_code}
        user_data = u_resp.json() or {}
        repos_data = r_resp.json() if r_resp.status_code == 200 and isinstance(r_resp.json(), list) else []
        orgs_data = o_resp.json() if o_resp.status_code == 200 and isinstance(o_resp.json(), list) else []
        events_data = e_resp.json() if e_resp.status_code == 200 and isinstance(e_resp.json(), list) else []

        commit_emails: list[str] = []
        for ev in events_data:
            if not isinstance(ev, dict) or ev.get("type") != "PushEvent":
                continue
            commits = ((ev.get("payload") or {}).get("commits") or [])
            for c in commits:
                if not isinstance(c, dict):
                    continue
                em = str((c.get("author") or {}).get("email") or "").strip().lower()
                if em and "noreply" not in em and "@" in em and em not in commit_emails:
                    commit_emails.append(em)

        return {
            "status_code": 200,
            "login": user_data.get("login"),
            "name": user_data.get("name"),
            "bio": user_data.get("bio"),
            "company": user_data.get("company"),
            "location": user_data.get("location"),
            "blog": user_data.get("blog"),
            "public_repos": user_data.get("public_repos"),
            "followers": user_data.get("followers"),
            "following": user_data.get("following"),
            "created_at": user_data.get("created_at"),
            "orgs": [str(o.get("login")) for o in orgs_data[:8] if isinstance(o, dict) and o.get("login")],
            "public_commit_emails": commit_emails[:6],
            "recent_repos": [
                {
                    "name": r.get("name"),
                    "language": r.get("language"),
                    "stars": r.get("stargazers_count", 0),
                    "forks": r.get("forks_count", 0),
                    "homepage": r.get("homepage"),
                    "url": r.get("html_url"),
                }
                for r in repos_data[:10]
                if isinstance(r, dict)
            ],
        }
    except (httpx.HTTPError, ValueError):
        return {}


async def run_auto_target_sweep(
    raw_target: str,
    *,
    namespace: str | None = None,
    sync_to_graph: bool = True,
    include_hudson_rock: bool = False,
    max_hops: int = 2,
    pivot_budget: int = 6,
) -> dict[str, Any]:
    """Executes an adaptive multi-hop passive OSINT sweep for any target and persists it."""
    cleaned = raw_target.strip()
    sweep_id = f"sweep_{uuid.uuid4().hex[:8]}"
    created_at = time.time()
    bounded_hops = max(1, min(int(max_hops), 3))
    bounded_budget = max(1, min(int(pivot_budget), 12))
    pivots_executed: list[dict[str, str]] = []
    target_type, normalized = classify_osint_target(cleaned)
    ns = sanitize_namespace(namespace or f"sweep-{normalized}")

    sections: dict[str, Any] = {}
    triples: list[EntityTriple] = []
    recon_reports: list[dict[str, Any]] = []
    identity_pivots: list[dict[str, Any]] = []

    if target_type in ("github_profile", "username"):
        username_res, gh_res = await asyncio.gather(
            scan_username(normalized, include_hudson_rock=include_hudson_rock),
            _fetch_github_dossier(normalized),
        )
        sections["username_scan"] = username_res
        if gh_res.get("status_code") == 200:
            sections["github_dossier"] = gh_res
            if gh_res.get("company"):
                triples.append(EntityTriple(normalized, "affiliated_with", str(gh_res["company"]), 0.88))
            if gh_res.get("location"):
                triples.append(EntityTriple(normalized, "located_in", str(gh_res["location"]), 0.78))
            for repo in (gh_res.get("recent_repos") or [])[:5]:
                if repo.get("name"):
                    triples.append(EntityTriple(normalized, "maintains_repo", str(repo["name"]), 0.94))

        for prof in username_res.get("found_profiles") or []:
            triples.append(EntityTriple(normalized, "has_account_on", str(prof["site"]), 0.9, source_url=str(prof.get("url", ""))))

        pivot_res = await run_identity_pivot(
            normalized,
            namespace=ns,
            sync_to_graph=False,
            include_hudson_rock=include_hudson_rock,
        )
        identity_pivots.append(pivot_res)

        linked_url = str(gh_res.get("blog") or "").strip()
        if not linked_url:
            dom_pivots = (username_res.get("pivots") or {}).get("domains") or []
            if dom_pivots:
                linked_url = str(dom_pivots[0].get("url") or dom_pivots[0].get("domain") or "")
        if linked_url:
            try:
                safe_linked = validate_url_safety(linked_url)
                linked_recon = await run_domain_recon(safe_linked, deep=True)
                sections["linked_domain_recon"] = linked_recon
                recon_reports.append(linked_recon)
                dom = str(linked_recon.get("domain") or "")
                if dom:
                    triples.append(EntityTriple(normalized, "links_to_domain", dom, 0.92, source_url=safe_linked))
                    for ip in (linked_recon.get("dns_tls") or {}).get("ips") or []:
                        triples.append(EntityTriple(dom, "resolves_to", str(ip), 0.9))
            except (SSRFValidationError, httpx.HTTPError, OSError, ValueError) as exc:
                logger.debug(f"Linked domain recon skipped: {exc}")

        sections["dorks"] = build_osint_dork_suite(
            str((sections.get("linked_domain_recon") or {}).get("domain") or normalized)
        )
        sections["recommended_arsenal"] = recommend_tools_for_entity("username", limit=8)

    elif target_type == "email":
        email_res = await scan_email(normalized, include_hudson_rock=include_hudson_rock)
        sections["email_scan"] = email_res
        dom = str(email_res.get("domain") or "")
        triples.append(EntityTriple(normalized, "uses_mail_domain", dom, 0.95))
        for chk in email_res.get("checks") or []:
            if chk.get("exists"):
                triples.append(EntityTriple(normalized, "registered_on", str(chk["service"]), 0.9))
        piv = await run_identity_pivot(
            normalized, namespace=ns, sync_to_graph=False, include_hudson_rock=include_hudson_rock
        )
        sections["identity_pivot"] = piv
        identity_pivots.append(piv)
        if dom and not email_res.get("is_disposable"):
            try:
                dom_recon = await run_domain_recon(dom, deep=True)
                sections["domain_recon"] = dom_recon
                recon_reports.append(dom_recon)
            except (SSRFValidationError, httpx.HTTPError, OSError, ValueError) as exc:
                logger.debug(f"Linked domain recon skipped: {exc}")
        sections["recommended_arsenal"] = recommend_tools_for_entity("email", limit=8)

    elif target_type == "domain_url":
        dom_recon = await run_domain_recon(normalized, deep=True)
        sections["domain_recon"] = dom_recon
        recon_reports.append(dom_recon)
        sections["dorks"] = build_osint_dork_suite(dom_recon["domain"])
        dom = dom_recon["domain"]
        public_ips = [ip for ip in ((dom_recon.get("dns_tls") or {}).get("ips") or []) if ":" not in str(ip)]
        if public_ips:
            try:
                ip_res = await run_ip_intel(public_ips[0])
                sections["ip_intel"] = ip_res
            except (SSRFValidationError, httpx.HTTPError, OSError, ValueError) as exc:
                logger.debug(f"Linked domain recon skipped: {exc}")
        for ip in public_ips[:3]:
            triples.append(EntityTriple(dom, "resolves_to", str(ip), 0.95, source_url=dom_recon["target_url"]))
        for sub in (dom_recon.get("ct_subdomains") or [])[:10]:
            triples.append(EntityTriple(dom, "has_subdomain", str(sub), 0.9))
        for ns_host in ((dom_recon.get("rdap") or {}).get("nameservers") or [])[:4]:
            triples.append(EntityTriple(dom, "delegates_dns_to", str(ns_host), 0.9))
        for idb in dom_recon.get("shodan_internetdb") or []:
            for cve in (idb.get("vulns") or [])[:6]:
                triples.append(EntityTriple(str(idb["ip"]), "flagged_with_cve", str(cve), 0.85))
        sections["recommended_arsenal"] = recommend_tools_for_entity("domain", limit=8)

    elif target_type == "ip":
        ip_res = await run_ip_intel(normalized)
        sections["ip_intel"] = ip_res
        idb = ip_res.get("shodan_internetdb") or {}
        recon_reports.append({"domain": ip_res["ip"], "shodan_internetdb": [idb]})
        org = (ip_res.get("geo_asn") or {}).get("org") or (ip_res.get("rdap") or {}).get("name")
        if org:
            triples.append(EntityTriple(ip_res["ip"], "operated_by", str(org), 0.92))
        for p in (idb.get("ports") or [])[:10]:
            triples.append(EntityTriple(ip_res["ip"], "exposes_port", f"port-{p}", 0.95))
        for cve in (idb.get("vulns") or [])[:8]:
            triples.append(EntityTriple(ip_res["ip"], "flagged_with_cve", str(cve), 0.85))
        sections["recommended_arsenal"] = recommend_tools_for_entity("ip", limit=8)

    elif target_type == "cve_or_hash":
        hc = await analyze_hash_or_cve(normalized)
        sections["hash_cve"] = hc
        if hc.get("kind") == "cve":
            cvss = (hc.get("details") or {}).get("cvss")
            if cvss is not None:
                triples.append(EntityTriple(hc["indicator"], "has_cvss_score", str(cvss), 0.98))
        sections["recommended_arsenal"] = recommend_tools_for_entity("document", limit=6)

    elif target_type == "crypto":
        cr = await inspect_crypto_address(normalized)
        sections["crypto_intel"] = cr
        triples.append(EntityTriple(normalized, "belongs_to_chain", cr["chain"], 0.96))
        sections["recommended_arsenal"] = recommend_tools_for_entity("crypto", limit=6)

    elif target_type == "phone":
        ph = inspect_phone_number(normalized)
        sections["phone_intel"] = ph
        if ph.get("country_region"):
            triples.append(EntityTriple(str(ph.get("e164") or normalized), "registered_in_region", str(ph["country_region"]), 0.9))
        sections["recommended_arsenal"] = recommend_tools_for_entity("email", limit=6)

    # Multi-hop recursive expansion across discovered pivots (Hop 2..max_hops)
    if bounded_hops >= 2:
        hop_pivots: list[dict[str, Any]] = []
        visited: set[str] = {normalized.lower()}

        # 1) Secondary subdomain + IP recon on primary domain sweeps
        if target_type == "domain_url" and "domain_recon" in sections:
            subs = (sections["domain_recon"].get("ct_subdomains") or [])[: min(3, bounded_budget)]
            for sub in subs:
                if len(pivots_executed) >= bounded_budget:
                    break
                sub_str = str(sub).lower()
                if sub_str in visited or sub_str == str(sections["domain_recon"].get("domain", "")).lower():
                    continue
                visited.add(sub_str)
                try:
                    sub_ip = await run_ip_intel(sub_str)
                    hop_pivots.append({"hop": 2, "kind": "subdomain_ip", "target": sub_str, "data": sub_ip})
                    pivots_executed.append({"hop": "2", "kind": "subdomain_ip", "target": sub_str})
                    triples.append(EntityTriple(sub_str, "resolves_to", sub_ip["ip"], 0.9))
                except (SSRFValidationError, httpx.HTTPError, OSError, ValueError) as exc:
                    logger.debug(f"Hop-2 subdomain IP pivot skipped for {sub_str}: {exc}")

        # 2) Public GitHub commit-email attribution + org pivots
        if target_type in ("github_profile", "username") and "github_dossier" in sections:
            gd = sections["github_dossier"]
            for org_name in (gd.get("orgs") or [])[:4]:
                triples.append(EntityTriple(normalized, "member_of_org", str(org_name), 0.92))
            for cem in (gd.get("public_commit_emails") or [])[: min(2, bounded_budget)]:
                if len(pivots_executed) >= bounded_budget or cem in visited:
                    continue
                visited.add(cem)
                try:
                    em_res = await scan_email(cem, include_hudson_rock=include_hudson_rock)
                    hop_pivots.append({"hop": 2, "kind": "commit_email", "target": cem, "data": em_res})
                    pivots_executed.append({"hop": "2", "kind": "commit_email", "target": cem})
                    triples.append(EntityTriple(normalized, "commits_with_email", cem, 0.94))
                except ValueError:
                    pass

        if hop_pivots:
            sections["multi_hop_pivots"] = hop_pivots

    correlations = correlate_osint_findings(
        recon_reports=recon_reports,
        identity_pivots=identity_pivots,
    )

    synced_count = 0
    if sync_to_graph and triples:
        knowledge_graph_store.add_triples(triples, persist=True, namespace=ns)
        synced_count = len(triples)

    payload = {
        "sweep_id": sweep_id,
        "created_at": created_at,
        "input": cleaned,
        "detected_type": target_type,
        "normalized_target": normalized,
        "max_hops": bounded_hops,
        "pivots_executed": pivots_executed,
        "hydradb_namespace": ns,
        "graph_triples_synced": synced_count,
        "correlations": correlations,
        "sections": sections,
    }
    storage.save_sweep(payload)
    return payload
