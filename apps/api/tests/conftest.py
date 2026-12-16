"""
Isolated Pytest Configuration for SPYDER Backend.
Redirects SQLite persistence to a temporary file and enables deterministic test seed data
only inside pytest so real workspace databases are never contaminated by test artifacts.
"""

from pathlib import Path

import pytest

from crawlmind_api.core.config import settings
from crawlmind_api.core.storage import storage
from crawlmind_api.crawler.engine import crawl_engine
from crawlmind_api.graph.store import knowledge_graph_store
from crawlmind_api.rag.vector_store import vector_store


@pytest.fixture(autouse=True, scope="session")
def _isolate_test_storage(tmp_path_factory: pytest.TempPathFactory):
    prev_db_path = storage.db_path
    prev_auto_seed = settings.AUTO_SEED_DEMO

    test_db: Path = tmp_path_factory.mktemp("spyder_test_db") / "test_spyder.db"
    storage.db_path = str(test_db)
    storage._init_schema()
    settings.AUTO_SEED_DEMO = True

    vector_store.clear(persist=False)
    knowledge_graph_store.clear(persist=False)
    crawl_engine.clear_all(persist=False)

    yield

    storage.db_path = prev_db_path
    settings.AUTO_SEED_DEMO = prev_auto_seed
