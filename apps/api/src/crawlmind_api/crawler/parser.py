"""
Parser & Content Extractor: HTML, Text/Markdown, JSON, XML Sitemap, and structured data.
"""

import re
from typing import Any
from urllib.parse import urljoin

from bs4 import BeautifulSoup, FeatureNotFound, Tag

from crawlmind_api.crawler.multiformat import StructuredDataExtractor


class ParsedPage:
    def __init__(
        self,
        url: str,
        title: str,
        clean_text: str,
        links: list[str],
        metadata: dict[str, Any],
        word_count: int,
        robots_meta: str | None = None,
        structured_data: dict[str, Any] | None = None,
    ):
        self.url = url
        self.title = title
        self.clean_text = clean_text
        self.links = links
        self.metadata = metadata
        self.word_count = word_count
        self.robots_meta = robots_meta
        self.structured_data = structured_data or {}


class DocumentParser:
    """HTML, plain text, XML sitemap, and structured microdata extraction engine."""

    @staticmethod
    def _make_soup(html: str) -> BeautifulSoup:
        try:
            return BeautifulSoup(html, "lxml")
        except FeatureNotFound:
            return BeautifulSoup(html, "html.parser")

    @classmethod
    def parse_content(cls, url: str, body: str, content_type: str = "text/html") -> ParsedPage:
        ctype = content_type.lower()
        if "text/plain" in ctype or "text/markdown" in ctype or "application/json" in ctype:
            clean_text = re.sub(r"\s+", " ", body).strip()
            return ParsedPage(
                url=url,
                title=url.rsplit("/", 1)[-1] or url,
                clean_text=clean_text,
                links=[],
                metadata={"url": url, "content_type": content_type},
                word_count=len(clean_text.split()),
            )
        return cls.parse_html(url, body)

    @classmethod
    def parse_html(cls, url: str, html: str) -> ParsedPage:
        soup = cls._make_soup(html)

        # Extract title
        title_tag = soup.find("title")
        title = title_tag.get_text(strip=True) if title_tag else "Untitled Document"

        # Metadata extraction (Meta Description, Robots Meta, Canonical URL, Headings)
        metadata: dict[str, Any] = {"url": url, "title": title}
        meta_desc = soup.find("meta", attrs={"name": re.compile(r"^description$", re.IGNORECASE)})
        if isinstance(meta_desc, Tag):
            content_val = meta_desc.get("content")
            if isinstance(content_val, str):
                metadata["description"] = content_val

        robots_meta: str | None = None
        meta_robots = soup.find("meta", attrs={"name": re.compile(r"^robots$", re.IGNORECASE)})
        if isinstance(meta_robots, Tag):
            robots_val = meta_robots.get("content")
            if isinstance(robots_val, str):
                robots_meta = robots_val.strip()
                metadata["robots_meta"] = robots_meta

        canonical_tag = soup.find("link", attrs={"rel": "canonical"})
        if isinstance(canonical_tag, Tag):
            href_val = canonical_tag.get("href")
            if isinstance(href_val, str):
                metadata["canonical_url"] = urljoin(url, href_val.strip())

        headings = [
            h.get_text(" ", strip=True)
            for h in soup.find_all(["h1", "h2"])[:12]
            if h.get_text(strip=True)
        ]
        if headings:
            metadata["headings"] = headings

        # Structured data before decomposing script tags
        json_ld = StructuredDataExtractor.extract_json_ld(soup)
        tables = StructuredDataExtractor.extract_html_tables(soup, max_tables=5)
        structured_data: dict[str, Any] = {}
        if json_ld:
            structured_data["json_ld"] = json_ld[:10]
        if tables:
            structured_data["tables"] = tables

        # Extract links BEFORE removing nav/header if needed? Actually keeping main body links avoids nav noise,
        # OR extracting all links first keeps discovery intact on documentation sites where sidebar has links!
        links: list[str] = []
        for anchor in soup.find_all("a", href=True):
            if isinstance(anchor, Tag):
                raw_href = anchor.get("href")
                if not isinstance(raw_href, str):
                    continue
                href = raw_href.strip()
                if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                    continue
                absolute_url = urljoin(url, href)
                if absolute_url.startswith(("http://", "https://")):
                    links.append(absolute_url)

        # Remove boilerplate tags before clean text extraction
        for tag in soup(["script", "style", "nav", "footer", "header", "noscript"]):
            tag.decompose()

        clean_text = soup.get_text(separator=" ", strip=True)
        clean_text = re.sub(r"\s+", " ", clean_text)
        word_count = len(clean_text.split())

        return ParsedPage(
            url=url,
            title=title,
            clean_text=clean_text,
            links=list(dict.fromkeys(links)),
            metadata=metadata,
            word_count=word_count,
            robots_meta=robots_meta,
            structured_data=structured_data,
        )

    @staticmethod
    def parse_sitemap(sitemap_xml: str) -> list[str]:
        try:
            soup = BeautifulSoup(sitemap_xml, "xml")
        except FeatureNotFound:
            soup = BeautifulSoup(sitemap_xml, "html.parser")
        return [loc.text.strip() for loc in soup.find_all("loc") if loc.text]
