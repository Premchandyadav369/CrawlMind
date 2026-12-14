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
    _ARSENAL_CACHE = raw if isinstance(raw, list) else []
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
