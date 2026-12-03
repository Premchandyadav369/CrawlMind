"""
Configuration Management for CrawlMind Enterprise Backend.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "CrawlMind Engine"
    VERSION: str = "1.1.0"
    ENVIRONMENT: str = "production"
    DEBUG: bool = False

    # Security & SSRF Rules
    ALLOW_PRIVATE_IPS: bool = False
    VERIFY_SSL: bool = True
    REQUIRE_API_KEY: bool = False
    ALLOWED_DOMAINS: list[str] = []
    BLOCKED_DOMAINS: list[str] = [
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
    ]
    MAX_CRAWL_DEPTH: int = 5
    MAX_PAGES_PER_JOB: int = 500
    MAX_RESPONSE_BYTES: int = 5 * 1024 * 1024  # 5 MB per page
    CRAWL_DELAY_SECONDS: float = 0.5
    DEFAULT_USER_AGENT: str = "CrawlMindBot/1.1 (+https://github.com/Premchandyadav369/CrawlMind)"

    # RAG & Vector Engine
    EMBEDDING_DIMENSION: int = 384
    CHUNK_SIZE: int = 500
    CHUNK_OVERLAP: int = 50
    DEFAULT_RRF_K: int = 60

    # Persistence
    STORAGE_DB_PATH: str = ""

    # API Keys & Auth
    API_KEY: str = "cm_live_enterprise_secret_key_2026"
    OPENAI_API_KEY: str = ""
    GEMINI_API_KEY: str = ""
    RATE_LIMIT_PER_MINUTE: int = 120

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
