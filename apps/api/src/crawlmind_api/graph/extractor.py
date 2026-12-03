"""
Named Entity Recognition (NER) & Subject-Predicate-Object Triplet Extractor.
"""

import re
from typing import ClassVar


class EntityTriple:
    def __init__(self, subject: str, predicate: str, object_: str, confidence: float = 0.85):
        self.subject = subject
        self.predicate = predicate
        self.object_ = object_
        self.confidence = confidence

    def to_dict(self) -> dict[str, float | str]:
        return {
            "subject": self.subject,
            "predicate": self.predicate,
            "object": self.object_,
            "confidence": self.confidence,
        }


class TripletExtractor:
    """Heuristic / Pattern-based Triplet Extractor for Knowledge Graphs."""

    # Simple relational verbs / indicators
    RELATION_PATTERNS: ClassVar[list[tuple[str, float]]] = [
        (
            r"(\b[A-Z][a-zA-Z0-9_]+\b)\s+(uses|implements|leverages|requires|builds|integrates|connects to|runs on)\s+(\b[A-Z][a-zA-Z0-9_]+\b)",
            0.9,
        ),
        (r"(\b[A-Z][a-zA-Z0-9_]+\b)\s+is an?\s+(\b[a-zA-Z0-9_]+\b)", 0.8),
    ]

    def extract_triples(self, text: str) -> list[EntityTriple]:
        triples: list[EntityTriple] = []
        sentences = re.split(r"[.!?]\s+", text)

        for sentence in sentences:
            for pattern, base_conf in self.RELATION_PATTERNS:
                matches = re.findall(pattern, sentence)
                for match in matches:
                    if len(match) == 3:
                        subj, pred, obj = match
                        triples.append(
                            EntityTriple(
                                subject=subj.strip(),
                                predicate=pred.strip(),
                                object_=obj.strip(),
                                confidence=base_conf,
                            )
                        )
                    elif len(match) == 2:
                        subj, obj = match
                        triples.append(
                            EntityTriple(
                                subject=subj.strip(),
                                predicate="is_a",
                                object_=obj.strip(),
                                confidence=base_conf,
                            )
                        )

        return triples


triplet_extractor = TripletExtractor()
