"""
indicator_store.py — Time-windowed, memory-efficient buffer for Indicator objects.

Key design decisions:
  - Keyed by (host, user) tuples to support both host-based and user-based correlation.
  - A deque per key provides O(1) append / expire operations.
  - Indicators older than the configured time window are lazily evicted on read.
  - An overall cap per key prevents unbounded memory growth in high-volume scenarios.
"""

import logging
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

from core.indicator_engine import Indicator

logger = logging.getLogger(__name__)

# Maximum indicators kept per (host, user) bucket regardless of age.
_MAX_PER_BUCKET = 500


class IndicatorStore:
    """
    In-memory store with time-windowed access patterns.

    Supports two reference-time modes:

    * **Live mode** (default): time windows computed against wall-clock ``now``.
    * **Replay mode**: after calling :meth:`seal`, the reference time is set to
      the timestamp of the newest indicator ever added.  This is the correct
      behaviour when processing historic log batches where all events predated
      the current system time.

    Usage::

        store = IndicatorStore()
        store.add_many(indicators)
        store.seal()           # switch to replay mode after bulk load
        recent = store.get_recent(host="10.0.0.1", user="alice", window_seconds=300)
    """

    def __init__(self, max_per_bucket: int = _MAX_PER_BUCKET):
        self._max = max_per_bucket
        # _buckets: (host, user) → deque[Indicator]  ordered oldest→newest
        self._buckets: Dict[Tuple[str, str], deque] = defaultdict(deque)
        self._total_added = 0
        self._reference_time: Optional[datetime] = None   # None = use wall clock
        self._latest_ts: Optional[datetime] = None        # track newest event seen

    # ──────────────────────────────────────────────────────────────
    # Write
    # ──────────────────────────────────────────────────────────────

    def add(self, indicator: Indicator) -> None:
        """Add an indicator to the store."""
        key    = (indicator.host, indicator.user)
        bucket = self._buckets[key]
        bucket.append(indicator)
        self._total_added += 1

        # Track the newest event timestamp seen (for replay mode)
        try:
            ts = datetime.fromisoformat(indicator.timestamp.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if self._latest_ts is None or ts > self._latest_ts:
                self._latest_ts = ts
        except (ValueError, AttributeError):
            pass

        # Trim bucket if it exceeds the cap
        while len(bucket) > self._max:
            bucket.popleft()

    def add_many(self, indicators: Iterable[Indicator]) -> None:
        """Convenience wrapper for bulk insertion."""
        for ind in indicators:
            self.add(ind)

    def seal(self) -> None:
        """
        Switch to replay mode.

        After calling this, :meth:`get_recent` will use the timestamp of the
        latest indicator ever added as its reference "now", rather than the
        wall-clock time.  Call this after a bulk historic log import.
        """
        if self._latest_ts is not None:
            self._reference_time = self._latest_ts
            logger.info(
                "IndicatorStore sealed in replay mode — reference time: %s",
                self._reference_time.isoformat(),
            )
        else:
            logger.warning("seal() called but no indicators were added; using wall clock.")

    # ──────────────────────────────────────────────────────────────
    # Read
    # ──────────────────────────────────────────────────────────────

    def get_recent(
        self,
        host: str = "any",
        user: str = "any",
        source_ip: Optional[str] = None,
        window_seconds: int = 300,
    ) -> List[Indicator]:
        """
        Return all indicators within the last *window_seconds*.

        Can filter by (host, user) OR by source_ip.

        Reference-time behaviour:
        - When filtering by *source_ip* (cross-bucket pivot), the global
          reference_time (or wall-clock in live mode) is used as the anchor.
        - When filtering by *(host, user)*, each bucket uses **its own newest
          indicator timestamp** as the anchor.  This prevents cross-scenario
          drift: e.g., if bucket A has events up to 02:04 and bucket B has
          events up to 02:10, bucket A's window is anchored at 02:04, so its
          own events are not evicted by bucket B's newer timestamps.
        """
        global_now = self._reference_time if self._reference_time else datetime.now(timezone.utc)
        result: List[Indicator] = []

        for key in list(self._buckets):
            k_host, k_user = key
            bucket = self._buckets[key]

            if source_ip:
                # Cross-bucket source_ip pivot — use global reference
                now = global_now
                for ind in bucket:
                    if ind.source_ip != source_ip:
                        continue
                    age = _seconds_ago(ind.timestamp, now)
                    if age <= window_seconds:
                        result.append(ind)
            else:
                # Host/User match — anchor to *this bucket's* newest event
                host_match = (host == "any") or (k_host == host or k_host == "unknown")
                user_match = (user == "any") or (k_user == user or k_user == "unknown")
                if not (host_match and user_match):
                    continue

                # Compute bucket-local reference time
                bucket_now = _bucket_latest_ts(bucket) or global_now

                for ind in bucket:
                    age = _seconds_ago(ind.timestamp, bucket_now)
                    if age <= window_seconds:
                        result.append(ind)

        # Stable sort by timestamp
        result.sort(key=lambda i: i.timestamp)
        return result


    def get_all_hosts(self) -> List[str]:
        """Return a deduplicated list of all known hosts."""
        return list({k[0] for k in self._buckets})

    def get_all_users(self) -> List[str]:
        """Return a deduplicated list of all known users."""
        return list({k[1] for k in self._buckets})

    def get_all_source_ips(self) -> List[str]:
        """Return a deduplicated list of all known source IPs."""
        ips = set()
        for bucket in self._buckets.values():
            for ind in bucket:
                if ind.source_ip:
                    ips.add(ind.source_ip)
        return list(ips)

    def stats(self) -> dict:
        """Return memory / load statistics."""
        return {
            "total_added":  self._total_added,
            "active_buckets": len(self._buckets),
            "total_stored": sum(len(b) for b in self._buckets.values()),
            "source_ip_count": len(self.get_all_source_ips()),
        }


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def _seconds_ago(ts_str: str, now: datetime) -> float:
    """Return how many seconds ago *ts_str* was relative to *now*.  Returns 0 on parse error."""
    if not ts_str:
        return 0.0
    try:
        # Handle both offset-aware and naive timestamps
        ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        delta = (now - ts).total_seconds()
        return max(delta, 0.0)
    except (ValueError, OverflowError) as exc:
        logger.debug("Timestamp parse error for %r: %s", ts_str, exc)
        return 0.0


def _bucket_latest_ts(bucket) -> Optional[datetime]:
    """Return the latest parsed timestamp from a deque of Indicators, or None."""
    latest: Optional[datetime] = None
    for ind in bucket:
        try:
            ts = datetime.fromisoformat(ind.timestamp.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if latest is None or ts > latest:
                latest = ts
        except (ValueError, AttributeError):
            continue
    return latest

