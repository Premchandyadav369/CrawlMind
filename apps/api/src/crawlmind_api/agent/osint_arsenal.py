"""
Awesome OSINT Arsenal Catalog & Pivot Recommender.
Backed by curated structured tool intelligence from rawfilejson/awesome-osint-arsenal (MIT),
megadose/holehe, and kaifcodec/user-scanner.
"""

import json
from collections import Counter
from pathlib import Path
from typing import Any

_ARSENAL_CACHE: list[dict[str, Any]] | None = None

ENTITY_CATEGORY_MAP: dict[str, tuple[str, ...]] = {
    "email": ("email-phone", "data-breach", "people-identity"),
    "username": ("username-social", "people-identity", "search-dorking"),
    "domain": ("domain-ip-network", "malware-threat-intel", "search-dorking"),
    "ip": ("domain-ip-network", "malware-threat-intel", "threat-intel-platforms"),
    "document": ("document-metadata", "digital-forensics", "search-dorking"),
    "person": ("people-identity", "username-social", "geolocation"),
    "crypto": ("crypto-blockchain", "malware-threat-intel"),
}


RUNNER_META: dict[str, tuple[str, str]] = {
    "username": ("Built-in Username & Social Scanner", "torvalds"),
    "email": ("Built-in Email Recon (Holehe / MX / PGP)", "security@github.com"),
    "domain": ("Built-in Domain, CT & Header Recon", "github.com"),
    "ip": ("Built-in IP, RDAP & Shodan Port Recon", "1.1.1.1"),
    "phone": ("Built-in Phone Number E.164 Inspector", "+14155552671"),
    "crypto": ("Built-in Blockchain Wallet Inspector", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"),
    "hash": ("Built-in CVE & MalwareBazaar Hash Intel", "CVE-2024-3094"),
    "dork": ("Built-in Defensive OSINT Dork Suite", "github.com"),
    "pivot": ("Built-in Universal Cross-Pivot Engine", "octocat"),
}

CATEGORY_RUNNER_MAP: dict[str, str] = {
    "username-social": "username",
    "email-phone": "email",
    "data-breach": "email",
    "people-identity": "pivot",
    "domain-ip-network": "domain",
    "bug-bounty": "domain",
    "company-business": "domain",
    "blue-team-defensive": "domain",
    "iot-devices": "ip",
    "malware-threat-intel": "hash",
    "threat-intel-platforms": "hash",
    "digital-forensics": "hash",
    "crypto-blockchain": "crypto",
    "search-dorking": "dork",
    "document-metadata": "dork",
    "dark-web": "dork",
    "geolocation": "dork",
    "image-facial": "pivot",
    "vehicle-aviation-maritime": "dork",
    "frameworks": "pivot",
    "red-team-offensive": "domain",
    "vpn-privacy": "ip",
    "hardware-hacking": "dork",
    "training-ctf": "hash",
    "learning-resources": "dork",
    "misc": "pivot",
}


def resolve_tool_runner(item: dict[str, Any]) -> str:
    """Maps any catalog tool entry to a native executable SPYDER runner."""
    cat = str(item.get("category") or "misc").lower()
    hay = f"{item.get('name', '')} {item.get('description', '')} {' '.join(item.get('tags', []))}".lower()
    if cat == "email-phone" and any(k in hay for k in ("phone", "sms", "caller", "hlr", "number", "telecom")):
        return "phone"
    if cat in ("domain-ip-network", "blue-team-defensive") and any(
        k in hay for k in ("shodan", "asn", "cidr", "bgp", "ip lookup", "geolocation", "port scan")
    ):
        return "ip"
    if any(k in hay for k in ("bitcoin", "ethereum", "blockchain", "wallet", "crypto")):
        return "crypto"
    if any(k in hay for k in ("dork", "google hacking")):
        return "dork"
    return CATEGORY_RUNNER_MAP.get(cat, "pivot")


def _arsenal_path() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "data" / "osint_arsenal.json"
        if candidate.exists():
            return candidate
    return Path.cwd() / "data" / "osint_arsenal.json"


def load_arsenal() -> list[dict[str, Any]]:
    global _ARSENAL_CACHE
    if _ARSENAL_CACHE is not None:
        return _ARSENAL_CACHE
    path = _arsenal_path()
    if not path.exists():
        _ARSENAL_CACHE = []
        return _ARSENAL_CACHE
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        _ARSENAL_CACHE = []
        return _ARSENAL_CACHE
    enriched: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        runner = resolve_tool_runner(item)
        label, placeholder = RUNNER_META.get(runner, RUNNER_META["pivot"])
        enriched.append(
            {
                **item,
                "spyder_runner": runner,
                "spyder_runner_label": label,
                "spyder_placeholder": placeholder,
            }
        )
    _ARSENAL_CACHE = enriched
    return _ARSENAL_CACHE


def list_arsenal_categories() -> list[dict[str, Any]]:
    tools = load_arsenal()
    counts = Counter(str(t.get("category") or "misc") for t in tools)
    return [{"category": cat, "count": cnt} for cat, cnt in counts.most_common()]


def search_arsenal(
    query: str = "", category: str | None = None, limit: int = 30
) -> dict[str, Any]:
    tools = load_arsenal()
    q = query.strip().lower()
    cat_filter = category.strip().lower() if category and category.strip() else None

    matched: list[dict[str, Any]] = []
    for item in tools:
        item_cat = str(item.get("category") or "misc").lower()
        if cat_filter and item_cat != cat_filter:
            continue
        if q:
            hay = " ".join(
                [
                    str(item.get("name", "")),
                    str(item.get("description", "")),
                    item_cat,
                    " ".join(str(tag) for tag in item.get("tags", [])),
                ]
            ).lower()
            if q not in hay:
                continue
        matched.append(item)
        if len(matched) >= limit:
            break

    return {
        "total_catalog_tools": len(tools),
        "returned": len(matched),
        "categories": list_arsenal_categories(),
        "tools": matched,
    }


def recommend_tools_for_entity(
    entity_type: str, limit: int = 8
) -> list[dict[str, Any]]:
    """Suggests best-fit OSINT tools from the arsenal for a discovered entity type."""
    tools = load_arsenal()
    target_cats = ENTITY_CATEGORY_MAP.get(entity_type.lower(), ("frameworks", "search-dorking"))
    prioritized: list[dict[str, Any]] = []
    for cat in target_cats:
        for item in tools:
            if str(item.get("category", "")).lower() == cat and item not in prioritized:
                prioritized.append(item)
                if len(prioritized) >= limit:
                    return prioritized
    return prioritized[:limit]
