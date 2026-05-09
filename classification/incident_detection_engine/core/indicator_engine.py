"""
indicator_engine.py — Convert raw feature dicts to typed Indicator objects.
"""

from __future__ import annotations
import uuid
from dataclasses import dataclass, field
from typing import List, Dict, Any


@dataclass
class Indicator:
    """A single typed behavioral indicator derived from a normalized event."""
    indicator_id:   str
    indicator_type: str    # e.g. "powershell_encoded", "lsass_access"
    host:           str
    user:           str
    source_ip:      str
    destination_ip: str
    timestamp:      str
    process_name:   str
    command_line:   str
    file_path:      str
    metadata:       Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "indicator_id":   self.indicator_id,
            "indicator_type": self.indicator_type,
            "host":           self.host,
            "user":           self.user,
            "source_ip":      self.source_ip,
            "destination_ip": self.destination_ip,
            "timestamp":      self.timestamp,
            "process_name":   self.process_name,
            "command_line":   self.command_line,
            "file_path":      self.file_path,
            "metadata":       self.metadata,
        }


def feature_to_indicator(feature: dict) -> Indicator:
    """Convert a single feature dict to an Indicator object."""
    return Indicator(
        indicator_id   = str(uuid.uuid4()),
        indicator_type = feature.get("indicator_type", "unknown"),
        host           = feature.get("host", "unknown"),
        user           = feature.get("user", "unknown"),
        source_ip      = feature.get("source_ip", ""),
        destination_ip = feature.get("destination_ip", ""),
        timestamp      = feature.get("timestamp", ""),
        process_name   = feature.get("process_name", ""),
        command_line   = feature.get("command_line", ""),
        file_path      = feature.get("file_path", ""),
        metadata       = feature.get("metadata", {}),
    )


def features_to_indicators(features: List[dict]) -> List[Indicator]:
    """Convert a list of feature dicts to Indicator objects."""
    return [feature_to_indicator(f) for f in features]
