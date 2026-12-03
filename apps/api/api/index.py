"""
Vercel Serverless Function Entrypoint for CrawlMind FastAPI Backend.
"""

import sys
import os

# Ensure src directory is in Python path for Vercel Serverless execution
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from crawlmind_api.main import app  # noqa: F401
