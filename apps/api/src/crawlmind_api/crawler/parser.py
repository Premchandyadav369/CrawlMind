"""
Parser & Content Extractor: HTML, Text/Markdown, JSON, XML Sitemap, Contacts, Feeds, and Assets.
"""

import re
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup, FeatureNotFound, Tag

from crawlmind_api.crawler.multiformat import StructuredDataExtractor

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
HANDLE_RE = re.compile(r"(?:^|\s)(@[A-Za-z0-9_]{3,30})\b")
API_ENDPOINT_RE = re.compile(
    r"(?:https?://[^\s\"'<>]+/(?:api|v[1-9]|graphql)[^\s\"'<>]*|/(?:api|graphql|v[1-9])/[A-Za-z0-9_./-]{2,80})",
    re.IGNORECASE,
)
CLOUD_BUCKET_RE = re.compile(
    r"\b(?:[A-Za-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|s3://[A-Za-z0-9.-]+|storage\.googleapis\.com/[A-Za-z0-9._-]+|[A-Za-z0-9.-]+\.blob\.core\.windows\.net)\b",
    re.IGNORECASE,
)
ASSET_EXTENSIONS = (".pdf", ".csv", ".json", ".xml", ".zip", ".tar.gz", ".xlsx", ".docx")
SOCIAL_HOSTS = (
    "github.com",
    "linkedin.com",
    "x.com",
    "twitter.com",
    "youtube.com",
    "instagram.com",
)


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
        investigative_data: dict[str, Any] | None = None,
    ):
        self.url = url
        self.title = title
        self.clean_text = clean_text
        self.links = links
        self.metadata = metadata
        self.word_count = word_count
        self.robots_meta = robots_meta
        self.structured_data = structured_data or {}
        self.investigative_data = investigative_data or {}


class DocumentParser:
    """HTML, plain text, XML sitemap, and structured OSINT/microdata extraction engine."""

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
            emails = sorted(set(EMAIL_RE.findall(clean_text)))[:25]
            return ParsedPage(
                url=url,
                title=url.rsplit("/", 1)[-1] or url,
                clean_text=clean_text,
                links=[],
                metadata={"url": url, "content_type": content_type},
                word_count=len(clean_text.split()),
                investigative_data={
                    "emails": emails,
                    "phones": [],
                    "social_links": [],
                    "assets": [],
                    "feeds": [],
                    "script_hosts": [],
                    "external_domains": [],
                },
            )
        return cls.parse_html(url, body)

    @classmethod
    def parse_html(cls, url: str, html: str) -> ParsedPage:
        soup = cls._make_soup(html)
        source_host = urlparse(url).netloc.lower()

        # Extract title
        title_tag = soup.find("title")
        title = title_tag.get_text(strip=True) if title_tag else "Untitled Document"

        # Metadata extraction (Description, OpenGraph, Robots Meta, Canonical URL, Headings)
        metadata: dict[str, Any] = {"url": url, "title": title}
        meta_desc = soup.find("meta", attrs={"name": re.compile(r"^description$", re.IGNORECASE)})
        if isinstance(meta_desc, Tag):
            content_val = meta_desc.get("content")
            if isinstance(content_val, str):
                metadata["description"] = content_val

        for og_tag in soup.find_all("meta", attrs={"property": re.compile(r"^og:", re.IGNORECASE)}):
            if isinstance(og_tag, Tag):
                prop = og_tag.get("property")
                val = og_tag.get("content")
                if isinstance(prop, str) and isinstance(val, str):
                    metadata[prop] = val.strip()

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

        for meta_key in ("author", "generator", "copyright"):
            mtag = soup.find("meta", attrs={"name": re.compile(rf"^{meta_key}$", re.IGNORECASE)})
            if isinstance(mtag, Tag):
                mval = mtag.get("content")
                if isinstance(mval, str) and mval.strip():
                    metadata[meta_key] = mval.strip()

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

        # Extract feeds & external scripts
        feeds: list[str] = []
        for link_tag in soup.find_all("link", href=True):
            if isinstance(link_tag, Tag):
                rel = " ".join(link_tag.get("rel") or []).lower()
                ltype = str(link_tag.get("type") or "").lower()
                href_raw = link_tag.get("href")
                if isinstance(href_raw, str) and (
                    "alternate" in rel or "rss" in ltype or "atom" in ltype
                ):
                    feeds.append(urljoin(url, href_raw.strip()))

        script_hosts: list[str] = []
        for script_tag in soup.find_all("script", src=True):
            if isinstance(script_tag, Tag):
                src_val = script_tag.get("src")
                if isinstance(src_val, str):
                    abs_src = urljoin(url, src_val.strip())
                    shost = urlparse(abs_src).netloc.lower()
                    if shost and shost != source_host:
                        script_hosts.append(shost)

        # Extract links, contacts, social profiles, and document assets
        links: list[str] = []
        mailto_emails: list[str] = []
        phones: list[str] = []
        social_links: list[str] = []
        assets: list[str] = []
        external_domains: list[str] = []

        for anchor in soup.find_all("a", href=True):
            if isinstance(anchor, Tag):
                raw_href = anchor.get("href")
                if not isinstance(raw_href, str):
                    continue
                href = raw_href.strip()
                if not href or href.startswith(("#", "javascript:")):
                    continue
                if href.lower().startswith("mailto:"):
                    email_val = href[7:].split("?")[0].strip()
                    if email_val:
                        mailto_emails.append(email_val)
                    continue
                if href.lower().startswith("tel:"):
                    tel_val = href[4:].strip()
                    if tel_val:
                        phones.append(tel_val)
                    continue

                absolute_url = urljoin(url, href)
                if absolute_url.startswith(("http://", "https://")):
                    links.append(absolute_url)
                    parsed_link = urlparse(absolute_url)
                    lhost = parsed_link.netloc.lower()
                    if lhost and lhost != source_host:
                        external_domains.append(lhost)
                    if any(sh in lhost for sh in SOCIAL_HOSTS):
                        social_links.append(absolute_url)
                    if parsed_link.path.lower().endswith(ASSET_EXTENSIONS):
                        assets.append(absolute_url)

        # Remove boilerplate tags before clean text extraction
        for tag in soup(["script", "style", "nav", "footer", "header", "noscript"]):
            tag.decompose()

        clean_text = soup.get_text(separator=" ", strip=True)
        clean_text = re.sub(r"\s+", " ", clean_text)
        word_count = len(clean_text.split())

        text_emails = EMAIL_RE.findall(clean_text)
        handles = [h.strip() for h in HANDLE_RE.findall(clean_text)]
        api_endpoints = API_ENDPOINT_RE.findall(html[:120_000])
        cloud_buckets = CLOUD_BUCKET_RE.findall(html[:120_000])

        investigative_data = {
            "emails": list(dict.fromkeys([*mailto_emails, *text_emails]))[:30],
            "phones": list(dict.fromkeys(phones))[:20],
            "handles": list(dict.fromkeys(handles))[:25],
            "social_links": list(dict.fromkeys(social_links))[:30],
            "assets": list(dict.fromkeys(assets))[:30],
            "feeds": list(dict.fromkeys(feeds))[:15],
            "script_hosts": list(dict.fromkeys(script_hosts))[:25],
            "external_domains": list(dict.fromkeys(external_domains))[:50],
            "api_endpoints": list(dict.fromkeys(api_endpoints))[:25],
            "cloud_buckets": list(dict.fromkeys(cloud_buckets))[:20],
        }

        return ParsedPage(
            url=url,
            title=title,
            clean_text=clean_text,
            links=list(dict.fromkeys(links)),
            metadata=metadata,
            word_count=word_count,
            robots_meta=robots_meta,
            structured_data=structured_data,
            investigative_data=investigative_data,
        )

    @staticmethod
    def parse_sitemap(sitemap_xml: str) -> list[str]:
        try:
            soup = BeautifulSoup(sitemap_xml, "xml")
        except FeatureNotFound:
            soup = BeautifulSoup(sitemap_xml, "html.parser")
        return [loc.text.strip() for loc in soup.find_all("loc") if loc.text]
