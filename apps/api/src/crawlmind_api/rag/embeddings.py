"""
Vector Embedding Generator using deterministic cross-process BLAKE2b feature hashing & cosine similarity.
"""

import hashlib
import math
import re

from crawlmind_api.core.config import settings


class EmbeddingGenerator:
    """Fast deterministic feature-hash embedding generator safe across workers & restarts."""

    def __init__(self, dimension: int = settings.EMBEDDING_DIMENSION):
        self.dimension = dimension

    def _stable_bin(self, token: str) -> tuple[int, float]:
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
        raw = int.from_bytes(digest[:4], "big")
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        return raw % self.dimension, sign

    def generate(self, text: str) -> list[float]:
        vec = [0.0] * self.dimension
        words = re.findall(r"\w+", text.lower())
        if not words:
            return vec

        # Unigram + bigram hashing for richer semantic matching
        tokens = list(words)
        if len(words) > 1:
            tokens.extend(f"{words[i]}_{words[i + 1]}" for i in range(len(words) - 1))

        for token in tokens:
            idx, sign = self._stable_bin(token)
            vec[idx] += sign

        # L2 normalize vector
        magnitude = math.sqrt(sum(v * v for v in vec))
        if magnitude > 0:
            vec = [v / magnitude for v in vec]
        return vec

    @staticmethod
    def cosine_similarity(v1: list[float], v2: list[float]) -> float:
        if len(v1) != len(v2):
            return 0.0
        dot = sum(a * b for a, b in zip(v1, v2))
        return float(dot)


embedding_generator = EmbeddingGenerator()
