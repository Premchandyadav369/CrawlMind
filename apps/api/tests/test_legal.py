from crawlmind_api.crawler.legal import PIIDataMinimizer, RobotsMetaInspector


def test_pii_data_minimizer_redacts_ssn_cards_and_secrets():
    raw_text = (
        "Contact agent with SSN 123-45-6789, Card 4111-2222-3333-4444, "
        "api_key=super_secret_token_value_12345, and sk-proj1234567890abcdef."
    )
    sanitized = PIIDataMinimizer.sanitize(raw_text)
    assert "123-45-6789" not in sanitized
    assert "4111-2222-3333-4444" not in sanitized
    assert "super_secret_token_value_12345" not in sanitized
    assert "sk-proj1234567890abcdef" not in sanitized
    assert "[REDACTED-SSN]" in sanitized
    assert "[REDACTED-CARD]" in sanitized
    assert "[REDACTED-KEY]" in sanitized
    assert "[REDACTED-SECRET]" in sanitized


def test_robots_meta_inspector_noindex():
    headers = {"X-Robots-Tag": "noindex, nofollow"}
    directives = RobotsMetaInspector.inspect(headers)
    assert directives["noindex"] is True
    assert directives["nofollow"] is True


def test_robots_meta_inspector_html_meta():
    directives = RobotsMetaInspector.inspect({}, "noindex, noarchive")
    assert directives["noindex"] is True
    assert directives["noarchive"] is True
    assert directives["nofollow"] is False
