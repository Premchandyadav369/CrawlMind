"""
Root Vercel Serverless Function Entrypoint for CrawlMind API.
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "apps", "api", "src"))

from crawlmind_api.main import app  # noqa: F401
