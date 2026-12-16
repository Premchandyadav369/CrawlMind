from crawlmind_api.crawler.frontier import URLFrontier
from crawlmind_api.crawler.parser import DocumentParser


def test_frontier_deduplication():
    frontier = URLFrontier()
    assert frontier.add_target("https://example.com/page1", depth=0) is True
    assert frontier.add_target("https://example.com/page1/", depth=1) is False
    assert frontier.visited_count == 1


def test_document_parser_html():
    html = """
    <html>
        <head><title>Test Page</title></head>
        <body>
            <p>Welcome to CrawlMind testing environment.</p>
            <a href="/about">About Us</a>
        </body>
    </html>
    """
    parsed = DocumentParser.parse_html("https://example.com", html)
    assert parsed.title == "Test Page"
    assert "CrawlMind testing environment" in parsed.clean_text
    assert "https://example.com/about" in parsed.links


def test_document_parser_extracts_apis_buckets_and_author_metadata():
    html = """
    <html>
        <head>
            <title>API Surface</title>
            <meta name="author" content="SecOps Team" />
            <meta name="generator" content="Next.js 14" />
        </head>
        <body>
            <script>
                const endpoint = "/api/v2/users";
                const bucket = "https://acme-backups.s3.amazonaws.com/archive.zip";
            </script>
            <p>Endpoint docs at /graphql</p>
        </body>
    </html>
    """
    parsed = DocumentParser.parse_html("https://example.com/docs", html)
    assert parsed.metadata.get("author") == "SecOps Team"
    assert parsed.metadata.get("generator") == "Next.js 14"
    inv = parsed.investigative_data
    assert any("/api/v2/users" in ep for ep in inv.get("api_endpoints", []))
    assert any("acme-backups.s3.amazonaws.com" in b for b in inv.get("cloud_buckets", []))
