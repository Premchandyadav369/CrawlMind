"""
Semantic Document Chunker with deterministic IDs, overlap, and metadata retention.
"""

import hashlib
from typing import Any

from crawlmind_api.core.config import settings


class DocumentChunk:
    def __init__(
        self,
        chunk_id: str,
        doc_url: str,
        title: str,
        text: str,
        start_char: int,
        end_char: int,
        chunk_index: int,
    ):
        self.chunk_id = chunk_id
        self.doc_url = doc_url
        self.title = title
        self.text = text
        self.start_char = start_char
        self.end_char = end_char
        self.chunk_index = chunk_index

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunk_id": self.chunk_id,
            "doc_url": self.doc_url,
            "title": self.title,
            "text": self.text,
            "start_char": self.start_char,
            "end_char": self.end_char,
            "chunk_index": self.chunk_index,
        }


class SemanticChunker:
    """Chunks documents into sliding-window segments with deterministic cross-process IDs."""

    def __init__(
        self,
        chunk_size: int = settings.CHUNK_SIZE,
        chunk_overlap: int = settings.CHUNK_OVERLAP,
    ):
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap

    @staticmethod
    def _deterministic_id(url: str, offset: int) -> str:
        digest = hashlib.blake2b(f"{url}::{offset}".encode(), digest_size=6).hexdigest()
        return f"chk_{digest}"

    def chunk_document(self, url: str, title: str, text: str) -> list[DocumentChunk]:
        words = text.split()
        if not words:
            return []

        chunks: list[DocumentChunk] = []
        step = max(1, self.chunk_size - self.chunk_overlap)

        for idx, i in enumerate(range(0, len(words), step)):
            chunk_words = words[i : i + self.chunk_size]
            chunk_text = " ".join(chunk_words)

            start_char = text.find(chunk_words[0]) if chunk_words else 0
            end_char = start_char + len(chunk_text)

            chunk_id = self._deterministic_id(url, i)
            chunks.append(
                DocumentChunk(
                    chunk_id=chunk_id,
                    doc_url=url,
                    title=title,
                    text=chunk_text,
                    start_char=start_char,
                    end_char=end_char,
                    chunk_index=idx,
                )
            )

        return chunks
