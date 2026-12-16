"""
Configuration Management for SPYDER Enterprise Intelligence Backend.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "SPYDER Intelligence Engine"
    VERSION: str = "2.0.0"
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
    DEFAULT_USER_AGENT: str = "SPYDERBot/2.0 (+https://github.com/Premchandyadav369/CrawlMind)"

    # RAG & Vector Engine
    EMBEDDING_DIMENSION: int = 384
    CHUNK_SIZE: int = 500
    CHUNK_OVERLAP: int = 50
    DEFAULT_RRF_K: int = 60

    # HydraDB Distributed Graph Database (https://github.com/hydra-db/hydradb)
    HYDRADB_ENABLED: bool = False
    HYDRADB_URL: str = "http://127.0.0.1:8443"
    HYDRADB_ADMIN_URL: str = "http://127.0.0.1:9090"
    HYDRADB_BOLT_URI: str = "bolt://127.0.0.1:7687"
    HYDRADB_TOKEN: str = "local-development-token-32-bytes"
    HYDRADB_NAMESPACE: str = "default"
    HYDRADB_GRAPH_ID: str = "default"
    HYDRADB_CELL_ID: str = "cell-0"
    HYDRADB_TIMEOUT_SECONDS: float = 5.0

    # Persistence
    STORAGE_DB_PATH: str = ""
    AUTO_SEED_DEMO: bool = False
    REDIS_URL: str = ""

    # API Keys & Auth & Optional Threat-Intel Feeds
    API_KEY: str = "cm_live_enterprise_secret_key_2026"
    OPENAI_API_KEY: str = ""
    GEMINI_API_KEY: str = ""
    HIBP_API_KEY: str = ""
    INTELX_API_KEY: str = ""
    PLAYWRIGHT_ENABLED: bool = False
    RATE_LIMIT_PER_MINUTE: int = 120

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
