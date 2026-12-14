"""
Detective / Investigative OSINT Mode Engine.
Isolates crawls by Investigation Case and separates all discovered intelligence into
distinct domains, entities, contacts, document assets, security signals, and evidence logs.
"""

import time
import uuid
from typing import Any

from crawlmind_api.agent.identity_osint import run_identity_pivot
from crawlmind_api.agent.osint_arsenal import recommend_tools_for_entity
from crawlmind_api.agent.osint_correlator import correlate_osint_findings
from crawlmind_api.agent.osint_tools import run_domain_recon
from crawlmind_api.core.security import validate_url_safety
from crawlmind_api.crawler.engine import crawl_engine
from crawlmind_api.graph.extractor import EntityTriple, triplet_extractor
from crawlmind_api.graph.hydradb import hydradb_client, sanitize_namespace
from crawlmind_api.rag.summarizer import extractive_summarizer


class DetectiveCase:
    def __init__(
        self,
        case_id: str,
        title: str,
        target_urls: list[str],
        notes: str = "",
        follow_external_links: bool = True,
        ignore_robots: bool = True,
        skip_pii_redaction: bool = False,
        max_depth: int = 3,
        max_pages: int = 30,
        max_domains: int = 12,
    ):
        self.case_id = case_id
        self.title = title
        self.target_urls = target_urls
        self.notes = notes
        self.follow_external_links = follow_external_links
        self.ignore_robots = ignore_robots
        self.skip_pii_redaction = skip_pii_redaction
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.max_domains = max_domains
        self.hydradb_namespace = sanitize_namespace(f"detective-{case_id}")
        self.recon_reports: list[dict[str, Any]] = []
        self.identity_pivots: list[dict[str, Any]] = []
        self.job_id: str | None = None
        self.created_at = time.time()

    def _get_job(self):
        return crawl_engine.get_job(self.job_id) if self.job_id else None

    def to_summary(self) -> dict[str, Any]:
        job = self._get_job()
        return {
            "case_id": self.case_id,
            "title": self.title,
            "notes": self.notes,
            "target_urls": self.target_urls,
            "job_id": self.job_id,
            "status": job.status if job else "INITIALIZING",
            "pages_crawled": job.pages_crawled if job else 0,
            "pages_failed": job.pages_failed if job else 0,
            "discovered_domains": len(job.discovered_domains) if job else 0,
            "follow_external_links": self.follow_external_links,
            "ignore_robots": self.ignore_robots,
            "skip_pii_redaction": self.skip_pii_redaction,
            "hydradb_namespace": self.hydradb_namespace,
            "hydradb_enabled": hydradb_client.enabled,
            "max_depth": self.max_depth,
            "max_pages": self.max_pages,
            "max_domains": self.max_domains,
            "created_at": self.created_at,
        }

    def build_separated_dossier(self) -> dict[str, Any]:
        """Separates all crawled data for this investigation into structured intelligence buckets."""
        job = self._get_job()
        docs = job.crawled_documents if job else []

        domains_map: dict[str, dict[str, Any]] = {}
        domain_links: list[dict[str, str]] = []
        seen_domain_edges: set[tuple[str, str]] = set()

        contacts_emails: list[dict[str, str]] = []
        contacts_phones: list[dict[str, str]] = []
        contacts_handles: list[dict[str, str]] = []
        social_profiles: list[dict[str, str]] = []

        document_assets: list[dict[str, str]] = []
        feeds: list[dict[str, str]] = []
        script_hosts: list[dict[str, str]] = []
        structured_schemas: list[dict[str, Any]] = []
        extracted_tables: list[dict[str, Any]] = []

        entities_triples: list[dict[str, Any]] = []
        unique_entities: set[str] = set()
        security_signals: list[dict[str, Any]] = []
        ioc_findings: list[dict[str, str]] = []
        tech_stack_tags: set[str] = set()
        evidence_log: list[dict[str, Any]] = []

        for doc in docs:
            src_url = str(doc.get("url", ""))
            domain = str(doc.get("domain", ""))
            title = str(doc.get("title", "Untitled"))
            inv = doc.get("investigative_data") or {}
            sdata = doc.get("structured_data") or {}
            headers = doc.get("headers_snapshot") or {}

            # 1. Domains bucket
            if domain:
                entry = domains_map.setdefault(
                    domain,
                    {
                        "domain": domain,
                        "pages_crawled": 0,
                        "external_refs": 0,
                        "role": "seed_or_crawled",
                    },
                )
                entry["pages_crawled"] += 1

            for ext_dom in inv.get("external_domains", []):
                clean_ext = str(ext_dom).split(":")[0]
                if not clean_ext:
                    continue
                if clean_ext not in domains_map:
                    domains_map[clean_ext] = {
                        "domain": clean_ext,
                        "pages_crawled": 0,
                        "external_refs": 0,
                        "role": "referenced_external",
                    }
                domains_map[clean_ext]["external_refs"] += 1
                if domain and clean_ext != domain and (domain, clean_ext) not in seen_domain_edges:
                    seen_domain_edges.add((domain, clean_ext))
                    domain_links.append({"source": domain, "target": clean_ext})

            # 2. Contacts & Handles bucket
            for email in inv.get("emails", []):
                contacts_emails.append({"value": email, "source_url": src_url, "domain": domain})
            for phone in inv.get("phones", []):
                contacts_phones.append({"value": phone, "source_url": src_url, "domain": domain})
            for handle in inv.get("handles", []):
                contacts_handles.append({"value": handle, "source_url": src_url, "domain": domain})
            for social in inv.get("social_links", []):
                social_profiles.append({"url": social, "source_url": src_url, "domain": domain})

            # 3. Assets, Feeds, Scripts & Structured Microdata bucket
            for asset in inv.get("assets", []):
                document_assets.append({"url": asset, "source_url": src_url})
            for feed in inv.get("feeds", []):
                feeds.append({"url": feed, "source_url": src_url})
            for sh in inv.get("script_hosts", []):
                script_hosts.append({"host": sh, "source_url": src_url})
            for schema in sdata.get("json_ld", []):
                structured_schemas.append({"source_url": src_url, "schema": schema})
            for tbl in sdata.get("tables", []):
                extracted_tables.append({"source_url": src_url, **tbl})

            # 4. Entities & Triples bucket (case-scoped)
            clean_text = str(doc.get("clean_text", ""))
            for triple in triplet_extractor.extract_triples(clean_text):
                unique_entities.add(triple.subject)
                unique_entities.add(triple.object_)
                entities_triples.append(
                    {
                        "subject": triple.subject,
                        "predicate": triple.predicate,
                        "object": triple.object_,
                        "confidence": triple.confidence,
                        "source_url": src_url,
                    }
                )

            # 5. Security, OSINT & Header Signals bucket
            osint_sig = doc.get("osint_signals") or {}
            for tag in osint_sig.get("tech_stack", []):
                tech_stack_tags.add(str(tag))
            for ioc in osint_sig.get("ioc_findings", []):
                ioc_findings.append({**ioc, "source_url": src_url})

            security_signals.append(
                {
                    "url": src_url,
                    "domain": domain,
                    "https": src_url.startswith("https://"),
                    "status_code": doc.get("status_code"),
                    "duration_ms": doc.get("duration_ms"),
                    "robots_allowed": doc.get("robots_allowed", True),
                    "server": headers.get("server"),
                    "x_powered_by": headers.get("x-powered-by"),
                    "hsts": "strict-transport-security" in headers,
                    "csp": "content-security-policy" in headers,
                    "x_robots_tag": headers.get("x-robots-tag"),
                    "security_grade": osint_sig.get("security_grade"),
                    "missing_headers": osint_sig.get("missing_headers", []),
                }
            )

            # 6. Evidence & Provenance Timeline bucket
            summary = extractive_summarizer.summarize_text(clean_text, max_sentences=2)
            evidence_log.append(
                {
                    "url": src_url,
                    "domain": domain,
                    "title": title,
                    "depth": doc.get("depth", 0),
                    "word_count": doc.get("word_count", 0),
                    "links_count": doc.get("links_count", 0),
                    "summary": summary,
                    "crawled_at": doc.get("crawled_at"),
                }
            )

        return {
            "case": self.to_summary(),
            "buckets": {
                "domains": {
                    "items": list(domains_map.values()),
                    "cross_domain_links": domain_links,
                },
                "entities": {
                    "unique_entities": sorted(unique_entities),
                    "triples": entities_triples,
                },
                "contacts": {
                    "emails": _dedupe_dicts(contacts_emails, ("value", "source_url")),
                    "phones": _dedupe_dicts(contacts_phones, ("value", "source_url")),
                    "handles": _dedupe_dicts(contacts_handles, ("value", "source_url")),
                    "social_profiles": _dedupe_dicts(social_profiles, ("url", "source_url")),
                },
                "assets": {
                    "files": _dedupe_dicts(document_assets, ("url", "source_url")),
                    "feeds": _dedupe_dicts(feeds, ("url", "source_url")),
                    "script_hosts": _dedupe_dicts(script_hosts, ("host", "source_url")),
                    "json_ld": structured_schemas,
                    "tables": extracted_tables,
                },
                "security_signals": security_signals,
                "osint": {
                    "tech_stack": sorted(tech_stack_tags),
                    "ioc_findings": _dedupe_dicts(ioc_findings, ("kind", "evidence", "source_url")),
                    "recon_reports": self.recon_reports,
                    "identity_pivots": self.identity_pivots,
                    "correlations": correlate_osint_findings(
                        recon_reports=self.recon_reports,
                        ioc_findings=_dedupe_dicts(ioc_findings, ("kind", "evidence", "source_url")),
                        security_signals=security_signals,
                        identity_pivots=self.identity_pivots,
                    ),
                    "arsenal_recommendations": (
                        recommend_tools_for_entity("email", limit=3)
                        + recommend_tools_for_entity("username", limit=3)
                        + recommend_tools_for_entity("domain", limit=3)
                    ),
                    "hydradb_namespace": self.hydradb_namespace,
                },
                "evidence": evidence_log,
            },
        }

    def sync_case_to_hydradb(self) -> int:
        """Pushes this investigation's separated domain & entity triples into an isolated HydraDB scope."""
        if not hydradb_client.enabled:
            return 0
        dossier = self.build_separated_dossier()
        buckets = dossier["buckets"]
        triples: list[EntityTriple] = []
        for link in buckets["domains"]["cross_domain_links"]:
            triples.append(
                EntityTriple(
                    subject=str(link["source"]),
                    predicate="links_to",
                    object_=str(link["target"]),
                    confidence=0.9,
                    case_id=self.case_id,
                )
            )
        for tr in buckets["entities"]["triples"]:
            triples.append(
                EntityTriple(
                    subject=str(tr["subject"]),
                    predicate=str(tr["predicate"]),
                    object_=str(tr["object"]),
                    confidence=float(tr.get("confidence", 0.85)),
                    source_url=str(tr.get("source_url", "")),
                    case_id=self.case_id,
                )
            )
        for email in buckets["contacts"]["emails"]:
            triples.append(
                EntityTriple(
                    subject=str(email["domain"] or "Target"),
                    predicate="exposes_contact",
                    object_=str(email["value"]),
                    confidence=0.95,
                    source_url=str(email["source_url"]),
                    case_id=self.case_id,
                )
            )
        for rep in self.recon_reports:
            dom = str(rep.get("domain") or "")
            if not dom:
                continue
            for sub in (rep.get("ct_subdomains") or [])[:12]:
                triples.append(
                    EntityTriple(dom, "has_subdomain", str(sub), confidence=0.9, case_id=self.case_id)
                )
            reg = (rep.get("rdap") or {}).get("registrar")
            if reg:
                triples.append(
                    EntityTriple(dom, "registered_with", str(reg), confidence=0.9, case_id=self.case_id)
                )
            for idb in rep.get("shodan_internetdb") or []:
                ip = str(idb.get("ip") or "")
                if not ip:
                    continue
                triples.append(EntityTriple(dom, "resolves_to", ip, confidence=0.95, case_id=self.case_id))
                for cve in (idb.get("vulns") or [])[:6]:
                    triples.append(EntityTriple(ip, "has_cve", str(cve), confidence=0.85, case_id=self.case_id))
        return hydradb_client.upsert_triples_sync(
            triples, namespace=self.hydradb_namespace, case_id=self.case_id
        )

    async def enrich_with_recon(self) -> list[dict[str, Any]]:
        """Runs passive OSINT DNS/TLS/robots/header recon on each seed URL of the case."""
        reports: list[dict[str, Any]] = []
        for url in self.target_urls[:5]:
            reports.append(await run_domain_recon(url))
        self.recon_reports = reports
        return reports

    async def run_case_identity_pivots(self, max_targets: int = 3) -> list[dict[str, Any]]:
        """Runs Holehe/User-Scanner identity pivots on emails/handles discovered in this case."""
        dossier = self.build_separated_dossier()
        contacts = dossier["buckets"]["contacts"]
        candidates: list[str] = []
        for em in contacts.get("emails", []):
            val = str(em.get("value", "")).strip()
            if val and val not in candidates:
                candidates.append(val)
        for h in contacts.get("handles", []):
            val = str(h.get("value", "")).strip().lstrip("@")
            if val and val not in candidates:
                candidates.append(val)

        pivots: list[dict[str, Any]] = []
        for target in candidates[:max_targets]:
            try:
                res = await run_identity_pivot(
                    target,
                    case_id=self.case_id,
                    namespace=self.hydradb_namespace,
                    sync_to_graph=True,
                )
                pivots.append(res)
            except ValueError:
                continue
        self.identity_pivots = pivots
        return pivots

    def export_markdown(self) -> str:
        dossier = self.build_separated_dossier()
        case = dossier["case"]
        b = dossier["buckets"]
        lines = [
            f"# Detective Investigation Dossier: {case['title']}",
            f"- **Case ID**: `{case['case_id']}`",
            f"- **Status**: `{case['status']}`",
            f"- **Seeds**: {', '.join(case['target_urls'])}",
            f"- **Cross-Domain Pivot**: `{case['follow_external_links']}` | **Demo Robots Override**: `{case['ignore_robots']}`",
            f"- **Pages Crawled**: {case['pages_crawled']} | **Domains Discovered**: {len(b['domains']['items'])}",
            "",
            "## 1. Domains & Infrastructure",
        ]
        for dom in b["domains"]["items"]:
            lines.append(
                f"- `{dom['domain']}` ({dom['role']}, crawled={dom['pages_crawled']}, refs={dom['external_refs']})"
            )

        lines.extend(["", "## 2. Entities & Triples"])
        for t in b["entities"]["triples"][:40]:
            lines.append(
                f"- **{t['subject']}** `{t['predicate']}` **{t['object']}** ({t['source_url']})"
            )

        lines.extend(["", "## 3. Contacts & Profiles"])
        for e in b["contacts"]["emails"]:
            lines.append(f"- Email: `{e['value']}` ({e['source_url']})")
        for s in b["contacts"]["social_profiles"]:
            lines.append(f"- Social: {s['url']} ({s['source_url']})")

        corrs = (b.get("osint") or {}).get("correlations") or []
        if corrs:
            lines.extend(["", "## 3b. Correlated Security Findings"])
            for c in corrs:
                lines.append(f"- **[{c['risk']}] {c['headline']}** — {c['explanation']}")

        lines.extend(["", "## 4. Evidence Timeline"])
        for ev in b["evidence"]:
            lines.append(f"### [{ev['title']}]({ev['url']})")
            lines.append(f"- Depth: {ev['depth']} | Words: {ev['word_count']}")
            lines.append(f"- Summary: {ev['summary']}")
            lines.append("")

        return "\n".join(lines)


def _dedupe_dicts(items: list[dict[str, str]], keys: tuple[str, ...]) -> list[dict[str, str]]:
    seen: set[tuple[str, ...]] = set()
    out: list[dict[str, str]] = []
    for item in items:
        sig = tuple(item.get(k, "") for k in keys)
        if sig not in seen:
            seen.add(sig)
            out.append(item)
    return out


class DetectiveEngine:
    """Manages isolated investigative OSINT cases."""

    def __init__(self) -> None:
        self.cases: dict[str, DetectiveCase] = {}

    async def start_case(
        self,
        title: str,
        target_urls: list[str],
        notes: str = "",
        follow_external_links: bool = True,
        ignore_robots: bool = True,
        skip_pii_redaction: bool = False,
        run_recon: bool = False,
        max_depth: int = 3,
        max_pages: int = 30,
        max_domains: int = 12,
        run_sync: bool = False,
    ) -> DetectiveCase:
        validated = [validate_url_safety(u) for u in target_urls]
        case_id = f"case_{uuid.uuid4().hex[:8]}"
        case = DetectiveCase(
            case_id=case_id,
            title=title.strip() or f"Investigation {case_id}",
            target_urls=validated,
            notes=notes,
            follow_external_links=follow_external_links,
            ignore_robots=ignore_robots,
            skip_pii_redaction=skip_pii_redaction,
            max_depth=max_depth,
            max_pages=max_pages,
            max_domains=max_domains,
        )
        self.cases[case_id] = case

        if run_recon:
            await case.enrich_with_recon()

        job_id = await crawl_engine.start_job(
            seed_urls=validated,
            max_depth=max_depth,
            max_pages=max_pages,
            run_sync=run_sync,
            mode="DETECTIVE",
            follow_external_links=follow_external_links,
            ignore_robots=ignore_robots,
            skip_pii_redaction=skip_pii_redaction,
            max_domains=max_domains,
            namespace=case.hydradb_namespace,
            case_id=case_id,
        )
        case.job_id = job_id
        return case

    def list_cases(self) -> list[dict[str, Any]]:
        ordered = sorted(self.cases.values(), key=lambda c: c.created_at, reverse=True)
        return [c.to_summary() for c in ordered]

    def get_case(self, case_id: str) -> DetectiveCase | None:
        return self.cases.get(case_id)

    def delete_case(self, case_id: str) -> bool:
        if case_id in self.cases:
            del self.cases[case_id]
            return True
        return False


detective_engine = DetectiveEngine()
