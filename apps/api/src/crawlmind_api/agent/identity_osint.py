"""
Identity & Cross-Pivot OSINT Engine for CrawlMind.
Inspired by and interoperable with:
- kaifcodec/user-scanner (username footprinting, confidence & identity pivot extraction)
- megadose/holehe (email-to-registered-account intelligence + optional plugin bridge)
- rawfilejson/awesome-osint-arsenal (entity-to-tool recommendations)

All built-in checks use safe, read-only public APIs/endpoints and feed discovered
identities directly into CrawlMind's Knowledge Graph and HydraDB namespaces.
"""

import asyncio
import hashlib
import importlib.util
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from crawlmind_api.agent.osint_arsenal import recommend_tools_for_entity
from crawlmind_api.core.config import settings
from crawlmind_api.graph.extractor import EntityTriple
from crawlmind_api.graph.store import knowledge_graph_store

logger = logging.getLogger("crawlmind.identity_osint")

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,40}$")
DISPOSABLE_DOMAINS = frozenset(
    {
        "mailinator.com",
        "guerrillamail.com",
        "10minutemail.com",
        "tempmail.com",
        "yopmail.com",
        "sharklasers.com",
        "trashmail.com",
    }
)
ROLE_LOCAL_PARTS = frozenset(
    {
        "abuse",
        "do-not-reply",
        "donotreply",
        "hostmaster",
        "mailer-daemon",
        "no-reply",
        "noreply",
        "postmaster",
        "webmaster",
    }
)
NON_MAILBOX_DOMAINS = frozenset(
    {
        "domain.com",
        "email.com",
        "example.com",
        "example.net",
        "example.org",
        "users.noreply.github.com",
        "yourdomain.com",
    }
)


@dataclass
class PlatformSpec:
    site: str
    category: str
    url_template: str
    probe_url_template: str | None = None
    parser: Callable[[httpx.Response], tuple[str, str, dict[str, Any]]] | None = None


def _extract_json_dict(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def generate_handle_permutations(seed: str, limit: int = 8) -> list[str]:
    """Social-Analyzer-inspired handle/name variations for fuzzy username lookups."""
    cleaned = seed.strip().lstrip("@").lower()
    parts = [p for p in re.split(r"[\s._-]+", cleaned) if p]
    candidates: list[str] = []
    if cleaned and USERNAME_RE.match(cleaned):
        candidates.append(cleaned)
    if len(parts) >= 2:
        first, last = parts[0], parts[-1]
        combos = [
            f"{first}{last}",
            f"{first}.{last}",
            f"{first}_{last}",
            f"{first}-{last}",
            f"{first[0]}{last}",
            f"{first}{last[0]}",
        ]
        for c in combos:
            if USERNAME_RE.match(c) and c not in candidates:
                candidates.append(c)
    elif len(parts) == 1:
        p = parts[0]
        for suffix in ("_dev", "-dev", ".dev", "official"):
            c = f"{p}{suffix}"
            if USERNAME_RE.match(c) and c not in candidates:
                candidates.append(c)
    return candidates[:limit]


def score_profile_match(status: str, confidence: str, extra: dict[str, Any]) -> tuple[int, str]:
    """Computes Social-Analyzer-style 0-100 confidence score and Good/Maybe/No tier."""
    if status != "FOUND":
        return 0, "no"
    score = 72 if confidence == "high" else 52
    rich_keys = ("name", "bio", "summary", "company", "location", "blog", "email", "followers", "karma")
    rich_hits = sum(1 for k in rich_keys if extra.get(k) not in (None, "", 0))
    score = min(100, score + rich_hits * 6)
    tier = "good" if score >= 75 else "maybe" if score >= 45 else "no"
    return score, tier


def _parse_github(resp: httpx.Response) -> tuple[str, str, dict[str, Any]]:
    if resp.status_code == 200:
        data = _extract_json_dict(resp)
        extra = {
            k: data[k]
            for k in (
                "name",
                "bio",
                "company",
                "location",
                "blog",
                "twitter_username",
                "email",
                "public_repos",
                "followers",
            )
            if data.get(k) not in (None, "")
        }
        return "FOUND", "high", extra
    if resp.status_code == 404:
        return "NOT_FOUND", "high", {}
    return "ERROR", "low", {"http_status": resp.status_code}


def _parse_gitlab(resp: httpx.Response) -> tuple[str, str, dict[str, Any]]:
    if resp.status_code == 200:
        try:
            items = resp.json()
        except ValueError:
            items = []
        if isinstance(items, list) and items:
            u = items[0] if isinstance(items[0], dict) else {}
            extra = {
                k: u[k]
                for k in ("name", "bio", "organization", "website_url", "state")
                if u.get(k)
            }
            return "FOUND", "high", extra
        return "NOT_FOUND", "high", {}
    return "ERROR", "low", {"http_status": resp.status_code}


def _parse_reddit(resp: httpx.Response) -> tuple[str, str, dict[str, Any]]:
    if resp.status_code == 200:
        data = _extract_json_dict(resp).get("data") or {}
        if isinstance(data, dict) and data.get("name"):
            return (
                "FOUND",
                "high",
                {
                    "title": (data.get("subreddit") or {}).get("title"),
                    "total_karma": data.get("total_karma"),
                    "verified": data.get("verified"),
                },
            )
    if resp.status_code == 404:
        return "NOT_FOUND", "high", {}
    return "ERROR", "low", {"http_status": resp.status_code}


def _parse_devto(resp: httpx.Response) -> tuple[str, str, dict[str, Any]]:
    if resp.status_code == 200:
        data = _extract_json_dict(resp)
        extra = {
            k: data[k]
            for k in ("name", "summary", "twitter_username", "github_username", "website_url", "location")
            if data.get(k)
        }
        return "FOUND", "high", extra
    if resp.status_code == 404:
        return "NOT_FOUND", "high", {}
    return "ERROR", "low", {"http_status": resp.status_code}


def _parse_hackernews(resp: httpx.Response) -> tuple[str, str, dict[str, Any]]:
    if resp.status_code == 200:
        data = _extract_json_dict(resp)
        if data.get("id"):
            return "FOUND", "high", {"karma": data.get("karma"), "about": str(data.get("about") or "")[:200]}
        return "NOT_FOUND", "high", {}
    return "ERROR", "low", {"http_status": resp.status_code}


def _parse_keybase(resp: httpx.Response) -> tuple[str, str, dict[str, Any]]:
    if resp.status_code == 200:
        them = _extract_json_dict(resp).get("them") or []
        if isinstance(them, list) and them:
            basics = them[0].get("basics") or {}
            profile = them[0].get("profile") or {}
            return (
                "FOUND",
                "high",
                {
                    "full_name": profile.get("full_name"),
                    "bio": profile.get("bio"),
                    "location": profile.get("location"),
                    "username": basics.get("username"),
                },
            )
        return "NOT_FOUND", "high", {}
    return "ERROR", "low", {"http_status": resp.status_code}


def _parse_status_200_vs_404(resp: httpx.Response) -> tuple[str, str, dict[str, Any]]:
    if resp.status_code == 200:
        return "FOUND", "medium", {}
    if resp.status_code == 404:
        return "NOT_FOUND", "high", {}
    return "ERROR", "low", {"http_status": resp.status_code}


USERNAME_PLATFORMS: list[PlatformSpec] = [
    PlatformSpec(
        "GitHub",
        "dev",
        "https://github.com/{u}",
        "https://api.github.com/users/{u}",
        _parse_github,
    ),
    PlatformSpec(
        "GitLab",
        "dev",
        "https://gitlab.com/{u}",
        "https://gitlab.com/api/v4/users?username={u}",
        _parse_gitlab,
    ),
    PlatformSpec(
        "Dev.to",
        "dev",
        "https://dev.to/{u}",
        "https://dev.to/api/users/by_username?url={u}",
        _parse_devto,
    ),
    PlatformSpec(
        "HackerNews",
        "dev",
        "https://news.ycombinator.com/user?id={u}",
        "https://hacker-news.firebaseio.com/v0/user/{u}.json",
        _parse_hackernews,
    ),
    PlatformSpec(
        "PyPI",
        "package",
        "https://pypi.org/user/{u}/",
        "https://pypi.org/user/{u}/",
        _parse_status_200_vs_404,
    ),
    PlatformSpec(
        "npm",
        "package",
        "https://www.npmjs.com/~{u}",
        "https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=1",
        _parse_status_200_vs_404,
    ),
    PlatformSpec(
        "Crates.io",
        "package",
        "https://crates.io/users/{u}",
        "https://crates.io/api/v1/users/{u}",
        _parse_status_200_vs_404,
    ),
    PlatformSpec(
        "DockerHub",
        "dev",
        "https://hub.docker.com/u/{u}",
        "https://hub.docker.com/v2/users/{u}/",
        _parse_status_200_vs_404,
    ),
    PlatformSpec(
        "HuggingFace",
        "ai",
        "https://huggingface.co/{u}",
        "https://huggingface.co/api/users/{u}/overview",
        _parse_status_200_vs_404,
    ),
    PlatformSpec(
        "Keybase",
        "identity",
        "https://keybase.io/{u}",
        "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}",
        _parse_keybase,
    ),
    PlatformSpec(
        "Reddit",
        "social",
        "https://www.reddit.com/user/{u}",
        "https://www.reddit.com/user/{u}/about.json",
        _parse_reddit,
    ),
    PlatformSpec(
        "Mastodon",
        "social",
        "https://mastodon.social/@{u}",
        "https://mastodon.social/api/v1/accounts/lookup?acct={u}",
        _parse_status_200_vs_404,
    ),
    PlatformSpec(
        "Gravatar",
        "identity",
        "https://en.gravatar.com/{u}",
        "https://en.gravatar.com/{u}.json",
        _parse_status_200_vs_404,
    ),
    PlatformSpec(
        "Bitbucket",
        "dev",
        "https://bitbucket.org/{u}/",
        "https://api.bitbucket.org/2.0/users/{u}",
        _parse_status_200_vs_404,
    ),
    PlatformSpec(
        "Chess.com",
        "community",
        "https://www.chess.com/member/{u}",
        "https://api.chess.com/pub/player/{u}",
        _parse_status_200_vs_404,
    ),
    PlatformSpec(
        "WordPress",
        "creator",
        "https://{u}.wordpress.com",
        "https://public-api.wordpress.com/rest/v1.1/sites/{u}.wordpress.com",
        _parse_status_200_vs_404,
    ),
]


def scanner_capabilities() -> dict[str, Any]:
    """Reports built-in providers plus optional external holehe / user-scanner plugin status."""
    holehe_installed = importlib.util.find_spec("holehe") is not None
    user_scanner_installed = importlib.util.find_spec("user_scanner") is not None
    return {
        "builtin_username_platforms": len(USERNAME_PLATFORMS),
        "builtin_email_checks": 5,
        "external_plugins": {
            "holehe_installed": holehe_installed,
            "user_scanner_installed": user_scanner_installed,
        },
        "arsenal_catalog_available": True,
    }


def _detect_mail_provider(domain: str) -> str:
    low = domain.lower()
    if low in ("gmail.com", "googlemail.com"):
        return "Google"
    if low in ("outlook.com", "hotmail.com", "live.com", "msn.com"):
        return "Microsoft"
    if low in ("proton.me", "protonmail.com", "pm.me"):
        return "Proton"
    if low in ("icloud.com", "me.com", "mac.com"):
        return "Apple"
    if low in DISPOSABLE_DOMAINS:
        return "Disposable"
    return "CustomDomain"


async def _run_optional_holehe_plugin(email: str) -> list[dict[str, Any]]:
    """Optional bridge if GPL 'holehe' CLI/package is installed locally by the operator."""
    if importlib.util.find_spec("holehe") is None:
        return []

    def _invoke() -> list[dict[str, Any]]:
        try:
            import trio  # type: ignore[import-untyped,import-not-found]
            from holehe.core import (  # type: ignore[import-untyped,import-not-found]
                get_functions,
                import_submodules,
            )

            modules = import_submodules("holehe.modules")
            funcs = get_functions(modules)[:40]
            out: list[dict[str, Any]] = []

            async def _run_all() -> None:
                async with httpx.AsyncClient(timeout=6.0) as client:
                    for fn in funcs:
                        try:
                            await fn(email, client, out)
                        except (httpx.HTTPError, KeyError, TypeError, ValueError) as mod_exc:
                            logger.debug(f"Holehe module error: {mod_exc}")

            trio.run(_run_all)
            return [item for item in out if isinstance(item, dict) and item.get("exists")]
        except (ImportError, OSError, RuntimeError, ValueError) as exc:
            logger.debug(f"Optional holehe bridge skipped: {exc}")
            return []

    return await asyncio.to_thread(_invoke)


async def _query_hudson_rock(target: str, is_email: bool) -> dict[str, Any]:
    endpoint = "search-by-email" if is_email else "search-by-username"
    param = "email" if is_email else "username"
    url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/{endpoint}"
    try:
        async with httpx.AsyncClient(timeout=6.0, verify=settings.VERIFY_SSL) as client:
            resp = await client.get(url, params={param: target})
        if resp.status_code == 200:
            data = _extract_json_dict(resp)
            stealers = data.get("stealers") or []
            return {
                "checked": True,
                "exposure_count": len(stealers) if isinstance(stealers, list) else 0,
                "stealers_summary": [
                    {
                        "stealer_family": s.get("stealer_family"),
                        "date_compromised": s.get("date_compromised"),
                        "operating_system": s.get("operating_system"),
                    }
                    for s in (stealers[:5] if isinstance(stealers, list) else [])
                    if isinstance(s, dict)
                ],
            }
        return {"checked": True, "exposure_count": 0, "status_code": resp.status_code}
    except httpx.HTTPError as exc:
        return {"checked": False, "error": str(exc)}


async def scan_username(
    username: str,
    categories: list[str] | None = None,
    include_hudson_rock: bool = False,
) -> dict[str, Any]:
    """Scans a target handle concurrently across public platforms with profile metadata extraction."""
    clean_u = username.strip().lstrip("@")
    if not USERNAME_RE.match(clean_u):
        raise ValueError("Username must be 2-40 characters (letters, digits, '.', '_', '-').")

    allowed_cats = {c.strip().lower() for c in categories} if categories else None
    specs = [
        spec
        for spec in USERNAME_PLATFORMS
        if not allowed_cats or spec.category.lower() in allowed_cats
    ]

    sem = asyncio.Semaphore(8)
    headers = {"User-Agent": settings.DEFAULT_USER_AGENT, "Accept": "application/json,text/html"}

    async def _probe(spec: PlatformSpec, client: httpx.AsyncClient) -> dict[str, Any]:
        profile_url = spec.url_template.format(u=clean_u)
        probe_url = (spec.probe_url_template or spec.url_template).format(u=clean_u)
        parser_fn = spec.parser or _parse_status_200_vs_404
        async with sem:
            try:
                resp = await client.get(probe_url)
                status, confidence, extra = parser_fn(resp)
                score, rating = score_profile_match(status, confidence, extra)
                return {
                    "site": spec.site,
                    "category": spec.category,
                    "status": status,
                    "confidence": confidence,
                    "score": score,
                    "rating": rating,
                    "url": profile_url,
                    "extra": extra,
                }
            except httpx.HTTPError as exc:
                return {
                    "site": spec.site,
                    "category": spec.category,
                    "status": "ERROR",
                    "confidence": "low",
                    "score": 0,
                    "rating": "no",
                    "url": profile_url,
                    "extra": {"error": str(exc)},
                }

    async with httpx.AsyncClient(timeout=5.0, headers=headers, follow_redirects=True) as client:
        results = await asyncio.gather(*(_probe(s, client) for s in specs))

    found = sorted(
        (r for r in results if r["status"] == "FOUND"),
        key=lambda r: int(r.get("score", 0)),
        reverse=True,
    )
    pivots = extract_identity_pivots(clean_u, found)
    hudson = await _query_hudson_rock(clean_u, is_email=False) if include_hudson_rock else None

    return {
        "target": clean_u,
        "target_type": "username",
        "scanned_count": len(results),
        "found_count": len(found),
        "found_profiles": found,
        "all_results": results,
        "pivots": pivots,
        "permutations": generate_handle_permutations(clean_u),
        "hudson_rock": hudson,
        "recommended_arsenal": recommend_tools_for_entity("username", limit=6),
    }


async def scan_email(
    email: str,
    use_external_plugins: bool = True,
    include_hudson_rock: bool = False,
) -> dict[str, Any]:
    """Runs passive/public email intelligence (Gravatar, OpenPGP, Keybase, GitHub, Mail domain, + Holehe bridge)."""
    clean_email = email.strip().lower()
    if not EMAIL_RE.match(clean_email):
        raise ValueError("Invalid email address format.")

    local_part, domain = clean_email.split("@", 1)
    email_md5 = hashlib.md5(clean_email.encode("utf-8"), usedforsecurity=False).hexdigest()
    headers = {"User-Agent": settings.DEFAULT_USER_AGENT, "Accept": "application/json"}

    checks: list[dict[str, Any]] = []

    async with httpx.AsyncClient(timeout=5.0, headers=headers, follow_redirects=True) as client:
        # 1. Gravatar MD5 profile & linked social accounts
        grav_url = f"https://en.gravatar.com/{email_md5}.json"
        try:
            r = await client.get(grav_url)
            if r.status_code == 200:
                entry = (_extract_json_dict(r).get("entry") or [{}])[0]
                checks.append(
                    {
                        "service": "Gravatar",
                        "exists": True,
                        "url": f"https://en.gravatar.com/{email_md5}",
                        "source": "builtin-public-api",
                        "extra": {
                            "preferred_username": entry.get("preferredUsername"),
                            "display_name": entry.get("displayName"),
                            "accounts": [
                                acc.get("url")
                                for acc in (entry.get("accounts") or [])
                                if isinstance(acc, dict) and acc.get("url")
                            ],
                        },
                    }
                )
            else:
                checks.append({"service": "Gravatar", "exists": False, "source": "builtin-public-api"})
        except httpx.HTTPError as exc:
            checks.append({"service": "Gravatar", "exists": False, "error": str(exc), "source": "builtin-public-api"})

        # 2. OpenPGP VKS lookup (keys.openpgp.org)
        pgp_url = f"https://keys.openpgp.org/vks/v1/by-email/{clean_email}"
        try:
            r = await client.get(pgp_url)
            checks.append(
                {
                    "service": "OpenPGP Keyserver",
                    "exists": r.status_code == 200,
                    "url": pgp_url if r.status_code == 200 else None,
                    "source": "builtin-public-api",
                }
            )
        except httpx.HTTPError as exc:
            checks.append({"service": "OpenPGP Keyserver", "exists": False, "error": str(exc), "source": "builtin-public-api"})

        # 3. GitHub public user lookup by email
        gh_url = f"https://api.github.com/search/users?q={clean_email}+in:email"
        try:
            r = await client.get(gh_url)
            items = _extract_json_dict(r).get("items") or []
            if r.status_code == 200 and isinstance(items, list) and items:
                user_obj = items[0] if isinstance(items[0], dict) else {}
                checks.append(
                    {
                        "service": "GitHub",
                        "exists": True,
                        "url": user_obj.get("html_url"),
                        "source": "builtin-public-api",
                        "extra": {"username": user_obj.get("login")},
                    }
                )
            else:
                checks.append({"service": "GitHub", "exists": False, "source": "builtin-public-api"})
        except httpx.HTTPError as exc:
            checks.append({"service": "GitHub", "exists": False, "error": str(exc), "source": "builtin-public-api"})

        # 4. Keybase email lookup
        kb_url = f"https://keybase.io/_/api/1.0/user/lookup.json?email={clean_email}"
        try:
            r = await client.get(kb_url)
            them = _extract_json_dict(r).get("them") or []
            if r.status_code == 200 and isinstance(them, list) and them:
                uname = (them[0].get("basics") or {}).get("username")
                checks.append(
                    {
                        "service": "Keybase",
                        "exists": True,
                        "url": f"https://keybase.io/{uname}" if uname else None,
                        "source": "builtin-public-api",
                        "extra": {"username": uname},
                    }
                )
            else:
                checks.append({"service": "Keybase", "exists": False, "source": "builtin-public-api"})
        except httpx.HTTPError as exc:
            checks.append({"service": "Keybase", "exists": False, "error": str(exc), "source": "builtin-public-api"})

        # 5. Optional HIBP v3 breach check when user configures HIBP_API_KEY
        if settings.HIBP_API_KEY:
            try:
                hb = await client.get(
                    f"https://haveibeenpwned.com/api/v3/breachedaccount/{clean_email}?truncateResponse=true",
                    headers={"hibp-api-key": settings.HIBP_API_KEY, "user-agent": settings.DEFAULT_USER_AGENT},
                )
                if hb.status_code == 200 and isinstance(hb.json(), list):
                    breaches = [b.get("Name") for b in hb.json() if isinstance(b, dict)][:15]
                    checks.append(
                        {
                            "service": "HaveIBeenPwned",
                            "exists": len(breaches) > 0,
                            "source": "hibp-v3-api",
                            "extra": {"breaches": breaches},
                        }
                    )
                elif hb.status_code == 404:
                    checks.append({"service": "HaveIBeenPwned", "exists": False, "source": "hibp-v3-api"})
            except (httpx.HTTPError, ValueError):
                pass

    holehe_hits = await _run_optional_holehe_plugin(clean_email) if use_external_plugins else []
    for hit in holehe_hits:
        checks.append(
            {
                "service": str(hit.get("name", "unknown")),
                "exists": bool(hit.get("exists")),
                "emailrecovery": hit.get("emailrecovery"),
                "phoneNumber": hit.get("phoneNumber"),
                "source": "holehe-plugin",
            }
        )

    pivots: dict[str, Any] = {"handles": [], "domains": [domain], "emails": [clean_email]}
    if USERNAME_RE.match(local_part) and local_part not in ROLE_LOCAL_PARTS:
        pivots["handles"].append({"handle": local_part, "source": "email_local_part", "confidence": "medium"})
    for c in checks:
        extra = c.get("extra") or {}
        for key in ("username", "preferred_username"):
            val = extra.get(key)
            if isinstance(val, str) and val and not any(h["handle"] == val for h in pivots["handles"]):
                pivots["handles"].append({"handle": val, "source": c["service"], "confidence": "high"})

    hudson = await _query_hudson_rock(clean_email, is_email=True) if include_hudson_rock else None

    return {
        "target": clean_email,
        "target_type": "email",
        "domain": domain,
        "mail_provider": _detect_mail_provider(domain),
        "is_disposable": domain in DISPOSABLE_DOMAINS,
        "is_role_address": local_part in ROLE_LOCAL_PARTS,
        "registered_count": sum(1 for c in checks if c.get("exists")),
        "checks": checks,
        "pivots": pivots,
        "hudson_rock": hudson,
        "plugin_status": scanner_capabilities()["external_plugins"],
        "recommended_arsenal": recommend_tools_for_entity("email", limit=6),
    }


def extract_identity_pivots(
    seed_handle: str, found_profiles: list[dict[str, Any]]
) -> dict[str, list[dict[str, str]]]:
    """
    User-Scanner-inspired pivot extraction: turns verified profile metadata into
    secondary handles, emails, and external domains cleanly.
    """
    handles: list[dict[str, str]] = []
    emails: list[dict[str, str]] = []
    domains: list[dict[str, str]] = []
    seen_handles = {seed_handle.lower()}
    seen_emails: set[str] = set()
    seen_domains: set[str] = set()

    for prof in found_profiles:
        site = str(prof.get("site") or "Unknown")
        extra = prof.get("extra") or {}
        for k in ("twitter_username", "github_username", "username"):
            val = extra.get(k)
            if isinstance(val, str) and val.strip():
                clean_h = val.strip().lstrip("@")
                if clean_h.lower() not in seen_handles and USERNAME_RE.match(clean_h):
                    seen_handles.add(clean_h.lower())
                    handles.append({"handle": clean_h, "via": site, "field": k})

        email_val = extra.get("email")
        if isinstance(email_val, str) and EMAIL_RE.match(email_val.strip()):
            em = email_val.strip().lower()
            local, dom = em.split("@", 1)
            if dom not in NON_MAILBOX_DOMAINS and local not in ROLE_LOCAL_PARTS and em not in seen_emails:
                seen_emails.add(em)
                emails.append({"email": em, "via": site})

        for link_key in ("blog", "website_url"):
            raw_url = extra.get(link_key)
            if isinstance(raw_url, str) and raw_url.strip():
                candidate = raw_url.strip()
                if not candidate.startswith(("http://", "https://")):
                    candidate = f"https://{candidate}"
                dom = urlparse(candidate).netloc.lower().split(":")[0]
                if dom and dom not in NON_MAILBOX_DOMAINS and dom not in seen_domains:
                    seen_domains.add(dom)
                    domains.append({"domain": dom, "via": site, "url": candidate})

    return {"handles": handles, "emails": emails, "domains": domains}


async def run_identity_pivot(
    target: str,
    case_id: str = "",
    namespace: str | None = None,
    sync_to_graph: bool = True,
    include_hudson_rock: bool = False,
) -> dict[str, Any]:
    """
    End-to-end OSINT Identity Pivot pipeline:
    1. Auto-detects email vs. username.
    2. Scans target via built-in Holehe/User-Scanner engines (+ optional installed plugins).
    3. Pivots 1 hop into discovered handles/emails cleanly.
    4. Persists Identity -> RegisteredPlatform / PivotTarget / ArsenalTool graph into Knowledge Graph + HydraDB.
    """
    cleaned = target.strip()
    is_email = bool(EMAIL_RE.match(cleaned))
    primary = (
        await scan_email(cleaned, include_hudson_rock=include_hudson_rock)
        if is_email
        else await scan_username(cleaned, include_hudson_rock=include_hudson_rock)
    )

    secondary_scans: list[dict[str, Any]] = []
    if is_email:
        for h in (primary.get("pivots") or {}).get("handles", [])[:2]:
            handle_val = h.get("handle")
            if isinstance(handle_val, str) and handle_val:
                try:
                    secondary_scans.append(await scan_username(handle_val))
                except ValueError:
                    continue
    else:
        for em in (primary.get("pivots") or {}).get("emails", [])[:1]:
            email_val = em.get("email")
            if isinstance(email_val, str) and email_val:
                try:
                    secondary_scans.append(await scan_email(email_val))
                except ValueError:
                    continue

    triples: list[EntityTriple] = []
    if is_email:
        for chk in primary.get("checks", []):
            if chk.get("exists"):
                triples.append(
                    EntityTriple(
                        cleaned,
                        "registered_on",
                        str(chk.get("service")),
                        confidence=0.9,
                        source_url=str(chk.get("url") or ""),
                        case_id=case_id,
                    )
                )
        for h in (primary.get("pivots") or {}).get("handles", [])[:5]:
            triples.append(
                EntityTriple(
                    cleaned,
                    "pivots_to_handle",
                    str(h["handle"]),
                    confidence=0.85,
                    case_id=case_id,
                )
            )
    else:
        for prof in primary.get("found_profiles", []):
            triples.append(
                EntityTriple(
                    cleaned.lstrip("@"),
                    "has_profile_on",
                    str(prof["site"]),
                    confidence=0.9 if prof.get("confidence") == "high" else 0.75,
                    source_url=str(prof.get("url") or ""),
                    case_id=case_id,
                )
            )
        for dom in (primary.get("pivots") or {}).get("domains", [])[:5]:
            triples.append(
                EntityTriple(
                    cleaned.lstrip("@"),
                    "links_domain",
                    str(dom["domain"]),
                    confidence=0.85,
                    source_url=str(dom.get("url") or ""),
                    case_id=case_id,
                )
            )
        for em in (primary.get("pivots") or {}).get("emails", [])[:3]:
            triples.append(
                EntityTriple(
                    cleaned.lstrip("@"),
                    "exposes_email",
                    str(em["email"]),
                    confidence=0.9,
                    case_id=case_id,
                )
            )

    for sec in secondary_scans:
        sec_target = str(sec.get("target"))
        for prof in sec.get("found_profiles", [])[:6]:
            triples.append(
                EntityTriple(
                    sec_target,
                    "has_profile_on",
                    str(prof["site"]),
                    confidence=0.85,
                    source_url=str(prof.get("url") or ""),
                    case_id=case_id,
                )
            )

    if sync_to_graph and triples:
        knowledge_graph_store.add_triples(
            triples,
            persist=True,
            namespace=namespace,
            case_id=case_id,
        )

    return {
        "seed": cleaned,
        "seed_type": "email" if is_email else "username",
        "primary": primary,
        "secondary_pivots": secondary_scans,
        "triples_added": len(triples),
        "hydradb_namespace": namespace or settings.HYDRADB_NAMESPACE,
    }
