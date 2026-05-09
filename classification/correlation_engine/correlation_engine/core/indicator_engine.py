"""
indicator_engine.py — Converts raw feature dicts into typed Indicator objects.

An Indicator is a named behavioural signal extracted from one or more events.
It is the atomic unit consumed by the correlation engine.
"""

import hashlib
import logging
from dataclasses import dataclass, field
from typing import List

logger = logging.getLogger(__name__)


@dataclass
class Indicator:
    """A single detected behavioural indicator."""

    indicator_id:   str         # deterministic hash of (type, host, user, ts)
    indicator_type: str         # key into scoring.json weights
    host:           str
    user:           str
    source_ip:      str
    dest_ip:        str
    timestamp:      str
    metadata:       dict = field(default_factory=dict)

    def __hash__(self):
        return hash(self.indicator_id)

    def __eq__(self, other):
        return isinstance(other, Indicator) and self.indicator_id == other.indicator_id


def features_to_indicators(features: List[dict]) -> List[Indicator]:
    """
    Convert a list of feature dicts (from feature_extractor) into Indicator objects.

    Args:
        features: Output of feature_extractor.extract_features().

    Returns:
        List of Indicator instances, de-duplicated by indicator_id.
    """
    seen_ids: set = set()
    indicators: List[Indicator] = []

    for feat in features:
        ind_type  = feat.get("indicator_type", "unknown")
        host      = feat.get("host", "unknown")
        user      = feat.get("user", "unknown")
        ts        = feat.get("timestamp", "")
        src_ip    = feat.get("source_ip", "")
        dst_ip    = feat.get("dest_ip", "")
        metadata  = feat.get("metadata", {})

        # Deterministic ID from key fields
        raw_id = f"{ind_type}|{host}|{user}|{ts}"
        ind_id = hashlib.md5(raw_id.encode()).hexdigest()  # noqa: S324 (not crypto)

        if ind_id in seen_ids:
            logger.debug("Duplicate indicator skipped: %s", ind_id)
            continue

        seen_ids.add(ind_id)
        indicators.append(
            Indicator(
                indicator_id=ind_id,
                indicator_type=ind_type,
                host=host,
                user=user,
                source_ip=src_ip,
                dest_ip=dst_ip,
                timestamp=ts,
                metadata=metadata,
            )
        )

    logger.debug("Generated %d indicators from %d features", len(indicators), len(features))
    return indicators
