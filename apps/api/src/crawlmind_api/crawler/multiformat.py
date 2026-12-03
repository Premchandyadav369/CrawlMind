"""
Multiformat Structured Data Extractor: JSON-LD, HTML Tables, and Meta Schemas.
"""

import json
import logging
from typing import Any

from bs4 import BeautifulSoup, Tag

logger = logging.getLogger("crawlmind.multiformat")


class StructuredDataExtractor:
    """Extracts JSON-LD, OpenGraph metadata, and HTML tables into structured JSON."""

    @staticmethod
    def extract_json_ld(soup: BeautifulSoup) -> list[dict[str, Any]]:
        schemas: list[dict[str, Any]] = []
        for script in soup.find_all("script", type="application/ld+json"):
            if not isinstance(script, Tag):
                continue
            text = script.string
            if not text:
                continue
            try:
                data = json.loads(text.strip())
                if isinstance(data, dict):
                    schemas.append(data)
                elif isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict):
                            schemas.append(item)
            except (json.JSONDecodeError, TypeError, ValueError) as e:
                logger.debug(f"Failed to parse JSON-LD script block: {e}")
        return schemas

    @staticmethod
    def extract_html_tables(soup: BeautifulSoup, max_tables: int = 10) -> list[dict[str, Any]]:
        tables_data: list[dict[str, Any]] = []
        for idx, table in enumerate(soup.find_all("table")[:max_tables]):
            if not isinstance(table, Tag):
                continue
            headers: list[str] = []
            for th in table.find_all("th"):
                headers.append(th.get_text(strip=True))

            rows: list[list[str]] = []
            for tr in table.find_all("tr"):
                row_cells = [td.get_text(strip=True) for td in tr.find_all("td")]
                if row_cells:
                    rows.append(row_cells)

            if rows:
                tables_data.append(
                    {
                        "table_index": idx,
                        "headers": headers,
                        "rows_count": len(rows),
                        "rows": rows[:50],  # cap at 50 rows per table
                    }
                )
        return tables_data
