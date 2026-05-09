"""
temporal_store.py — Enhanced temporal indicator store.

Provides time-series capabilities, temporal queries, and efficient
time-windowed operations for correlation analysis.
"""

import logging
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set, Tuple

from core.indicator_engine import Indicator

logger = logging.getLogger(__name__)


class TemporalStore:
    """
    Enhanced temporal store with time-series capabilities.
    
    Features:
    - Time-indexed storage for efficient temporal queries
    - Sliding window operations
    - Temporal pattern detection
    - Time-based aggregation
    """
    
    def __init__(self, max_window_hours: int = 24):
        """
        Args:
            max_window_hours: Maximum time window to keep data (for memory management)
        """
        self.max_window_hours = max_window_hours
        # Time-indexed storage: timestamp → list of indicators
        self._time_index: Dict[str, List[Indicator]] = defaultdict(list)
        # Entity-indexed storage: (host, user) → deque of indicators
        self._entity_index: Dict[Tuple[str, str], deque] = defaultdict(deque)
        # Source IP index
        self._ip_index: Dict[str, List[Indicator]] = defaultdict(list)
        # Indicator type index
        self._type_index: Dict[str, List[Indicator]] = defaultdict(list)
        # Deduplication set
        self._seen_ids: Set[str] = set()
        self._total_added = 0
        
    def add(self, indicator: Indicator) -> bool:
        """
        Add an indicator to the temporal store.
        
        Returns:
            True if added, False if duplicate
        """
        # Deduplication
        if indicator.indicator_id in self._seen_ids:
            return False
            
        self._seen_ids.add(indicator.indicator_id)
        self._total_added += 1
        
        # Add to time index
        ts_key = self._get_time_key(indicator.timestamp)
        self._time_index[ts_key].append(indicator)
        
        # Add to entity index
        entity_key = (indicator.host, indicator.user)
        self._entity_index[entity_key].append(indicator)
        
        # Add to IP index
        if indicator.source_ip and indicator.source_ip != "unknown":
            self._ip_index[indicator.source_ip].append(indicator)
            
        # Add to type index
        self._type_index[indicator.indicator_type].append(indicator)
        
        # Cleanup old data
        self._cleanup_old_data()
        
        return True
        
    def add_many(self, indicators: List[Indicator]) -> int:
        """Add multiple indicators, returns count added."""
        added = 0
        for ind in indicators:
            if self.add(ind):
                added += 1
        return added
        
    def get_recent(
        self,
        host: str = "any",
        user: str = "any",
        source_ip: Optional[str] = None,
        window_seconds: int = 300,
        end_time: Optional[datetime] = None,
    ) -> List[Indicator]:
        """
        Get indicators within a time window.
        
        Args:
            host: Host filter (or "any")
            user: User filter (or "any")
            source_ip: Source IP filter (optional)
            window_seconds: Time window in seconds
            end_time: End time for window (defaults to now)
            
        Returns:
            List of indicators within the window
        """
        if end_time is None:
            end_time = datetime.now(timezone.utc)
            
        start_time = end_time - timedelta(seconds=window_seconds)
        result: List[Indicator] = []
        
        # Iterate through time buckets
        current = start_time
        while current <= end_time:
            ts_key = self._get_time_key_from_datetime(current)
            if ts_key in self._time_index:
                for ind in self._time_index[ts_key]:
                    # Check time window precisely
                    ind_time = self._parse_timestamp(ind.timestamp)
                    if ind_time and start_time <= ind_time <= end_time:
                        # Apply filters
                        if host != "any" and ind.host != host and ind.host != "unknown":
                            continue
                        if user != "any" and ind.user != user and ind.user != "unknown":
                            continue
                        if source_ip and ind.source_ip != source_ip:
                            continue
                        result.append(ind)
            current += timedelta(minutes=1)  # Increment by minute
            
        # Sort by timestamp
        result.sort(key=lambda i: i.timestamp)
        return result
        
    def get_temporal_pattern(
        self,
        indicator_type: str,
        window_seconds: int = 300,
        min_count: int = 5,
    ) -> List[Dict]:
        """
        Detect temporal patterns (e.g., failed login within 2 minutes).
        
        Returns:
            List of pattern matches with timing information
        """
        patterns = []
        indicators = self._type_index.get(indicator_type, [])
        
        if len(indicators) < min_count:
            return patterns
            
        # Group by entity
        entity_groups: Dict[Tuple[str, str], List[Indicator]] = defaultdict(list)
        for ind in indicators:
            entity_groups[(ind.host, ind.user)].append(ind)
            
        for (host, user), group in entity_groups.items():
            if len(group) < min_count:
                continue
                
            # Sort by timestamp
            group.sort(key=lambda i: i.timestamp)
            
            # Find clusters within time window
            i = 0
            while i < len(group):
                cluster = [group[i]]
                j = i + 1
                
                while j < len(group):
                    time_diff = self._time_diff_seconds(
                        group[i].timestamp,
                        group[j].timestamp
                    )
                    if time_diff <= window_seconds:
                        cluster.append(group[j])
                        j += 1
                    else:
                        break
                        
                if len(cluster) >= min_count:
                    patterns.append({
                        "indicator_type": indicator_type,
                        "host": host,
                        "user": user,
                        "count": len(cluster),
                        "start_time": cluster[0].timestamp,
                        "end_time": cluster[-1].timestamp,
                        "duration_seconds": self._time_diff_seconds(
                            cluster[0].timestamp,
                            cluster[-1].timestamp
                        ),
                        "indicators": cluster,
                    })
                    
                i = j
                
        return patterns
        
    def get_time_series(
        self,
        indicator_type: Optional[str] = None,
        window_seconds: int = 3600,
        bucket_seconds: int = 60,
    ) -> List[Dict]:
        """
        Get time-series data for aggregation/visualization.
        
        Args:
            indicator_type: Filter by type (or None for all)
            window_seconds: Time window
            bucket_seconds: Bucket size for aggregation
            
        Returns:
            List of time buckets with counts
        """
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(seconds=window_seconds)
        
        buckets: Dict[datetime, int] = defaultdict(int)
        
        current = start_time
        while current <= end_time:
            bucket_start = current.replace(second=0, microsecond=0)
            indicators = self.get_recent(
                window_seconds=bucket_seconds,
                end_time=current,
            )
            
            if indicator_type:
                indicators = [i for i in indicators if i.indicator_type == indicator_type]
                
            buckets[bucket_start] = len(indicators)
            current += timedelta(seconds=bucket_seconds)
            
        return [
            {
                "timestamp": ts.isoformat(),
                "count": count,
            }
            for ts, count in sorted(buckets.items())
        ]
        
    def _get_time_key(self, timestamp_str: str) -> str:
        """Get time bucket key from timestamp string."""
        dt = self._parse_timestamp(timestamp_str)
        if dt:
            return self._get_time_key_from_datetime(dt)
        return "unknown"
        
    def _get_time_key_from_datetime(self, dt: datetime) -> str:
        """Get time bucket key from datetime (minute precision)."""
        return dt.strftime("%Y-%m-%dT%H:%M")
        
    def _parse_timestamp(self, ts_str: str) -> Optional[datetime]:
        """Parse timestamp string to datetime."""
        try:
            ts = ts_str.replace("Z", "+00:00")
            dt = datetime.fromisoformat(ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except (ValueError, AttributeError):
            return None
            
    def _time_diff_seconds(self, ts1: str, ts2: str) -> float:
        """Calculate time difference in seconds."""
        dt1 = self._parse_timestamp(ts1)
        dt2 = self._parse_timestamp(ts2)
        if dt1 and dt2:
            return abs((dt2 - dt1).total_seconds())
        return 0.0
        
    def _cleanup_old_data(self):
        """Remove data older than max_window_hours."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=self.max_window_hours)
        cutoff_key = self._get_time_key_from_datetime(cutoff)
        
        keys_to_remove = [
            key for key in self._time_index.keys()
            if key < cutoff_key
        ]
        
        for key in keys_to_remove:
            # Remove from seen_ids
            for ind in self._time_index[key]:
                self._seen_ids.discard(ind.indicator_id)
            del self._time_index[key]
            
    def stats(self) -> dict:
        """Return store statistics."""
        return {
            "total_added": self._total_added,
            "unique_indicators": len(self._seen_ids),
            "time_buckets": len(self._time_index),
            "entity_buckets": len(self._entity_index),
            "ip_count": len(self._ip_index),
            "type_count": len(self._type_index),
        }
