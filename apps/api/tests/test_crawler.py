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
