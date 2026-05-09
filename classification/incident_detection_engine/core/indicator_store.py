"""
indicator_store.py — Time-windowed in-memory indicator buffer.

Indexed by:
  - host
  - user
  - source_ip

Supports:
  - get_recent(window_seconds) — all indicators within window
  - get_by_host(host, window_seconds)
  - get_by_user(user, window_seconds)
  - get_by_source_ip(source_ip, window_seconds)
  - get_by_type(indicator_type, window_seconds)
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import List, Dict, Optional, Set

from .indicator_engine import Indicator

logger = logging.getLogger(__name__)


def _ts_to_epoch(ts: str) -> float:
    """Convert ISO-8601 timestamp string to POSIX epoch float."""
    if not ts:
        return time.time()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(ts[:26], fmt)
            return dt.replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    try:
        return float(ts)
    except (ValueError, TypeError):
        return time.time()


class IndicatorStore:
    """
    In-memory store with time-windowed retrieval for correlation.

    In batch (historic log) mode, 'now' is set to the maximum observed
    timestamp across all added indicators so that time-window queries
    work correctly on historic data.
    """

    def __init__(self) -> None:
        self._all:       List[Indicator] = []
        self._by_host:   Dict[str, List[Indicator]] = defaultdict(list)
        self._by_user:   Dict[str, List[Indicator]] = defaultdict(list)
        self._by_src_ip: Dict[str, List[Indicator]] = defaultdict(list)
        self._by_type:   Dict[str, List[Indicator]] = defaultdict(list)
        self._sealed     = False
        self._replay_now: Optional[float] = None  # set when sealed

    # ── Ingest ───────────────────────────────────────────────────────────────

    def add(self, indicator: Indicator) -> None:
        if self._sealed:
            raise RuntimeError("IndicatorStore is sealed; cannot add new indicators")
        self._all.append(indicator)
        self._by_host[indicator.host].append(indicator)
        self._by_user[indicator.user].append(indicator)
        self._by_type[indicator.indicator_type].append(indicator)
        if indicator.source_ip:
            self._by_src_ip[indicator.source_ip].append(indicator)

    def add_many(self, indicators: List[Indicator]) -> None:
        for ind in indicators:
            self.add(ind)

    def seal(self) -> None:
        """
        Seal the store for replay mode.
        Sets 'now' to the maximum observed timestamp so that historic
        log batches can still be correlated within time windows.
        """
        if self._all:
            max_ts = max(_ts_to_epoch(i.timestamp) for i in self._all)
            self._replay_now = max_ts
        self._sealed = True
        logger.debug("IndicatorStore sealed with replay_now=%s (total=%d)",
                     self._replay_now, len(self._all))

    # ── Retrieval ─────────────────────────────────────────────────────────────

    def _now(self) -> float:
        return self._replay_now if self._replay_now is not None else time.time()

    def _in_window(self, ind: Indicator, window_seconds: float) -> bool:
        epoch = _ts_to_epoch(ind.timestamp)
        return (self._now() - epoch) <= window_seconds

    def get_recent(
        self,
        window_seconds: float = 3600,
        host: Optional[str] = None,
        user: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> List[Indicator]:
        """Return indicators within the given time window, optionally filtered."""
        if host:
            base = self._by_host.get(host, [])
        elif user:
            base = self._by_user.get(user, [])
        elif source_ip:
            base = self._by_src_ip.get(source_ip, [])
        else:
            base = self._all
        return [i for i in base if self._in_window(i, window_seconds)]

    def get_by_host(self, host: str, window_seconds: float = 3600) -> List[Indicator]:
        return [i for i in self._by_host.get(host, [])
                if self._in_window(i, window_seconds)]

    def get_by_user(self, user: str, window_seconds: float = 3600) -> List[Indicator]:
        return [i for i in self._by_user.get(user, [])
                if self._in_window(i, window_seconds)]

    def get_by_source_ip(self, source_ip: str, window_seconds: float = 3600) -> List[Indicator]:
        return [i for i in self._by_src_ip.get(source_ip, [])
                if self._in_window(i, window_seconds)]

    def get_by_type(self, indicator_type: str, window_seconds: float = 3600) -> List[Indicator]:
        return [i for i in self._by_type.get(indicator_type, [])
                if self._in_window(i, window_seconds)]

    def get_types_for_host(self, host: str, window_seconds: float = 3600) -> Set[str]:
        return {i.indicator_type for i in self.get_by_host(host, window_seconds)}

    # ── Inventory ─────────────────────────────────────────────────────────────

    def get_all_hosts(self) -> List[str]:
        return list(self._by_host.keys())

    def get_all_users(self) -> List[str]:
        return list(self._by_user.keys())

    def get_all_source_ips(self) -> List[str]:
        return list(self._by_src_ip.keys())

    def get_all_indicator_types(self) -> List[str]:
        return list(self._by_type.keys())

    def stats(self) -> dict:
        return {
            "total_stored":    len(self._all),
            "active_hosts":    len(self._by_host),
            "active_users":    len(self._by_user),
            "source_ip_count": len(self._by_src_ip),
            "distinct_types":  len(self._by_type),
            "sealed":          self._sealed,
        }
